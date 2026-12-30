# Quantum-safe connections on Android: developer cheat sheet

Make your app's HTTPS connections use the hybrid post-quantum key exchange `X25519MLKEM768`. This
is based on measurements on Android 14 to 18 beta emulators and one Android 17 phone, made
30/12/2026. Details and limits are in the [technical report](report.md).

**Limits:** one test server, reached by IP address over TCP (no QUIC/HTTP3, SNI or ECH); emulators plus
one real phone (OnePlus, Android 17); default library settings. Untested versions are marked below.

*Preview: please report problems at <https://github.com/tase-nikol/privacy-scope/issues>.*
*CC BY 4.0.*

**Cite as:** Nikolaou, T. (2026). *PrivacyScope: post-quantum readiness of Android app traffic* (version 0.1.0-preview). Zenodo. <https://doi.org/10.5281/zenodo.25798104>

## What you get by default

| You use | Quantum-safe by default? | What decides it |
|---|---|---|
| Flutter `dart:io` HttpClient | **Yes**, every Android version | the app (Dart's own BoringSSL) |
| Cronet bundled in the app (Chromium 133+) | **Yes**, every Android version | the app |
| OkHttp + bundled Conscrypt 2.10.0 | **Yes**, every Android version | the app |
| WebView | Yes if WebView is 133+ (no on 124 and older) | the user's WebView version |
| Cronet from Google Play services | Yes if the provider is 133+ (no on 126) | the user's Play services version |
| HttpEngine (Android 14+) | Yes if 133+ (no on 121 and older) | the phone's Mainline version |
| OkHttp, HttpsURLConnection | **No** on Android 14 to 17; yes on the Android 18 beta | the phone's Conscrypt module |
| React Native `fetch` | **No** on Android 14 to 17; yes on the Android 18 beta | the phone's Conscrypt module (through OkHttp) |
| Ktor CIO engine | **No**, never (TLS 1.2, P-256/P-384 only) | the library |

Chromium-based components get ML-KEM by default from version 133, when Chromium turned it on for
mobile. We measured 126 and earlier as classical, and versions 127 to 132 weren't tested.

## What to do

**OkHttp or HttpsURLConnection.** Choose one:

- Bundle Conscrypt and put it first (works on every version tested):

  ```kotlin
  // build.gradle: implementation("org.conscrypt:conscrypt-android:2.10.0")
  Security.insertProviderAt(Conscrypt.newProvider(), 1)
  ```

  **Side effect:** as the first provider, Conscrypt handles *all* TLS in your app, including
  HttpsURLConnection and every third-party SDK, with its own defaults and at the version you ship. To
  change only one client, build an `SSLContext` from the Conscrypt provider and give its socket factory
  to that OkHttp client instead.

- Or, on Android 17 and later only, ask for the hybrid group yourself. Wrap your `SSLSocketFactory` so
  each socket gets:

  ```kotlin
  if (Build.VERSION.SDK_INT >= 37) { // Android 17
      socket.sslParameters = socket.sslParameters.apply {
          namedGroups = arrayOf("X25519MLKEM768", "X25519", "secp256r1", "secp384r1")
      }
  }
  ```

  Keep the version check: before Android 17 the method is missing at runtime and the call throws.

**React Native.** Give React Native an OkHttp client that uses Conscrypt:
`OkHttpClientProvider.setOkHttpClientFactory { … }`, with Conscrypt installed as above.

**Cronet.** Prefer a bundled Cronet on Chromium 133 or later if you need it on every phone. The Play
services provider is fine on phones with current Play services.

**WebView, HttpEngine.** Nothing to change in the app. Users get it with component updates.

**Flutter.** Nothing to change. `cronet_http` is also quantum-safe on current Play services.

**Ktor CIO.** Switch engines. CIO has no setting for key-exchange groups. Use an engine on a
quantum-safe stack, such as OkHttp with Conscrypt *(check that your Ktor version passes your OkHttp
client through)*.

**Your servers.** Clients only get ML-KEM from servers that support it. Enable `X25519MLKEM768` on your
own servers and CDN. Every quantum-safe client we saw sends an ML-KEM key share up front, so no extra
round trip is needed.

## Check it

- Point your app at `research/libmatrix/server/tls_mirror` and read `selected_group_name` in its log:
  `X25519MLKEM768` means quantum-safe.
- Or install PrivacyScope on a real phone and look at your app's label and technical details.
