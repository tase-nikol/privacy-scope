# libmatrix: which Android HTTP clients negotiate post-quantum key exchange

Supporting experiment for Paper A. It explains *why* apps differ: the TLS stack an app's HTTP client
uses, and the Android version or Play-delivered component under it, decide whether a connection uses
the hybrid X25519MLKEM768 group or a classical one.

Run 30/12/2026 on emulators. Every cell below was run 3 times against the default server; all runs
agreed except where marked.

## Results (server groups `X25519MLKEM768:X25519`)

PQ = PQ_PROTECTED (X25519MLKEM768 selected), CL = CLASSICAL_ONLY (X25519 selected; no ML-KEM offered).

| Client (variant) | Android 14 | Android 15 | Android 16 | Android 17 | Android 18 beta 2 |
|---|---|---|---|---|---|
| HttpsURLConnection | CL | CL | CL | CL | **PQ** |
| HttpsURLConnection + `setNamedGroups` (opt-in) | fails¹ | fails¹ | fails¹ | **PQ** | **PQ** |
| OkHttp 5.5.1 | CL | CL | CL | CL | **PQ** |
| OkHttp 5.5.1 + `setNamedGroups` (opt-in) | fails¹ | fails¹ | fails¹ | **PQ** | **PQ** |
| OkHttp 5.5.1 + Conscrypt 2.10.0 (bundled) | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |
| Cronet, bundled (cronet-bundled 500.1.0, Chromium 155) | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |
| Cronet, Play services provider | **PQ**² | CL ×1, PQ ×2² | **PQ**² | **PQ** | **PQ** |
| HttpEngine (platform Cronet) | CL (114) | CL (121) | **PQ** (133) | **PQ** (147) | **PQ** (159) |
| WebView | CL (113) | CL (124) | **PQ** (133) | **PQ** (145) | **PQ** (157) |
| Ktor 3.6.3, CIO engine | fails³ | fails³ | fails⁴ | fails³ | fails³ |
| Flutter 3.50.1, `dart:io` HttpClient (Dart 3.14.0) | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |
| Flutter + `cronet_http` 1.10.3 (opt-in) | **PQ** | PQ ×2, timeout ×1² | **PQ** | **PQ** | **PQ** |
| React Native 0.89.1 `fetch` (OkHttp 4.9.2) | CL | CL | CL | CL | **PQ** |
| React Native `fetch` + Conscrypt 2.10.0 (opt-in) | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |

Figures: [results/heatmap.svg](results/heatmap.svg) (default server), [heatmap-broad.svg](results/heatmap-broad.svg),
[heatmap-hrr.svg](results/heatmap-hrr.svg). Data: [results/matrix.csv](results/matrix.csv) (350 rows).

1. `SSLParameters.setNamedGroups` is in the SDK stubs from API 34, but the method is missing at
   runtime before Android 17 (`NoSuchMethodError` from `core-oj.jar`). HttpsURLConnection fails before
   connecting; OkHttp opens the TCP connection first, so the mirror logs a connection with no ClientHello.
2. Google Play services updated itself during the run (API 35: 24.23.35 → 26.49.34; Cronet provider
   126.0.6452.4 → 159.0.8154.58). The first run used provider 126, which is classical; later runs used
   159, which is PQ. The Flutter opt-in timeout coincides with the update. Rows record the provider version.
3. Ktor CIO speaks only TLS 1.2 and offers only P-256 and P-384, so it cannot connect to a server
   that accepts only X25519MLKEM768 and X25519. With P-256 allowed (`broad`) it connects with
   TLS 1.2 / secp256r1 (classical). The CIO TLS config has no named-group setting, so it has no opt-in.
4. On the freshly created API 36 AVD, CIO closes the connection before sending a ClientHello
   ("Negotiation failed due to EOS"), with every server setting and on a repeat run. On an older API 36
   emulator with the same build (BP22.250325.006), it behaves as on the other versions. Cause not identified.

### Other server settings

- `broad` (`X25519MLKEM768:X25519:secp256r1:secp384r1`): same as above, except Ktor CIO now connects (TLS 1.2, P-256).
- `hrr` (`X25519MLKEM768/X25519:secp256r1:secp384r1`, prefers ML-KEM even at the cost of a
  HelloRetryRequest): no client triggered a HelloRetryRequest. Every client that offers ML-KEM also
  sends an ML-KEM key share, and the classical clients do not offer it at all. So this matrix has no
  PQ_CAPABLE_NOT_USED rows: on Android today, "capable" and "used" coincide whenever the server supports ML-KEM.

### What decides the result

- **Bundled in the app** (OkHttp + Conscrypt, bundled Cronet, Dart's BoringSSL): PQ on every Android version.
  The app developer's choice decides.
- **Platform TLS** (HttpsURLConnection, OkHttp and React Native without Conscrypt): classical through Android 17,
  PQ in the Android 18 beta. Platform Conscrypt is a Mainline module (versions in the CSV), so this may reach
  older versions through Play system updates. Check on updated phones.
- **Play-delivered Chromium** (WebView, Play services Cronet, HttpEngine): classical at Chromium 126 and earlier,
  PQ at 133 and later (nothing in between was tested).
  On a real phone this depends on the installed WebView, Play services or Mainline version, not on the
  Android release. Emulator images ship old versions and do not update WebView, because there is no Play sign-in.

### Documented opt-ins tested

| Client | Opt-in | Result |
|---|---|---|
| HttpsURLConnection, OkHttp | `SSLParameters.setNamedGroups(["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"])` via a wrapping `SSLSocketFactory` | PQ on Android 17+; method missing at runtime on 14–16 |
| OkHttp, React Native | Bundle Conscrypt and use it (OkHttp's documented provider; React Native's `OkHttpClientProvider.setOkHttpClientFactory`) | PQ on all versions |
| Flutter | `package:cronet_http` | PQ when the Play services Cronet provider is recent; `dart:io` is already PQ |
| Ktor CIO | none: `TLSConfigBuilder` has no group setting | use another engine (e.g. OkHttp + Conscrypt) |
| WebView, Cronet, HttpEngine | none needed on current versions | |

## Used by the app

The app's "Likely reason" line on each app page applies these results
(`app/src/main/java/app/privacyscope/explain/`):
- **Detection:** it recognises the networking library in each installed app's APK. Native libraries
  (`libflutter.so`, `libreactnative*.so`, `libcronet.<version>.so`, `libconscrypt_jni.so`, `libmonochrome*.so`)
  and dex strings (OkHttp's `okhttp/<version>` user agent, `io.ktor.client.engine.cio`, the Cronet API,
  `android.net.http.HttpEngine`, `android.webkit.WebView`) are the evidence.
- **Device versions:** it reads the phone's Android version, Conscrypt module, WebView, Play services
  and HttpEngine versions.
- **Rules (`LibMatrix.kt`):** only measured versions decide PQ or classical. Versions between the last
  classical and the first PQ version measured are "untested", and the app does not guess for them.
  Platform Conscrypt module: classical up to 370549380 (measured on an Android 17 phone,
  [results/phone-android17](results/phone-android17/README.md)), PQ from 380299999; in between untested.
- **Guard:** `LibMatrixCsvTest` replays `results/matrix.csv` and `results/phone-android17/matrix.csv`
  through those rules: every measured label must be predicted. Update `LibMatrix.kt` when either is re-run.

The sentence is always phrased as "likely". The observed label stays the result, and the inference
is not exported.

## Validation

- tshark 5.0.1 read the loopback capture of the whole run independently (`results/sample.pcap`, port 8443 only):
  for all 339 connections with a ClientHello, offered groups, key-share groups, selected group and
  HelloRetryRequest agree with the mirror. All 314 labels recomputed from the tshark fields agree with
  `matrix.csv`. Planted errors in a copy of the CSV and of the mirror log were both detected.
- `test_libmatrix.py`: the mirror against OpenSSL `s_client` with known groups (hybrid, X25519,
  HelloRetryRequest, TLS 1.2, no shared group), plus the runner's labelling, chunk reassembly and
  connection attribution.

## Limits

- **Emulators, plus one phone.** A OnePlus CPH2645 on Android 17 (30/12/2026) gave the same label as
  the Android 17 emulator in all 42 runs ([results/phone-android17](results/phone-android17/README.md)).
- **Emulators, not phones (otherwise).** WebView, Play services and Mainline modules are the images' versions
  (or whatever Play services updated itself to during the run). Repeat the Play-delivered rows on real,
  updated phones before citing them as "Android N".
- **One server, on loopback, by IP address.** There is no SNI, so no ECH and no per-host behaviour. HTTP/1.1
  over TCP only: Cronet and WebView would use QUIC/HTTP/3 where a server advertises it, and their QUIC
  stacks are not measured here.
- **Labels describe this server only.** A client offering only classical groups gets X25519 from any server.
  A client offering ML-KEM gets it only from servers that support it.
- **Android 17+ needs `ACCESS_LOCAL_NETWORK`** to reach 10.0.2.2. Apps targeting API 37 failed without
  it (`ERR_LOCAL_NETWORK_PERMISSION_MISSING`). The Flutter app targets API 36 and was not affected.
- **Android 18 is a beta image** (16 KB pages, `google_apis_playstore_ps16k`).

## Layout and how to run

```
server/            tls_mirror.c (OpenSSL 3.5+), Makefile (`make tls_mirror certs`)
android/           Kotlin test app: HttpsURLConnection, OkHttp, OkHttp+Conscrypt, Cronet (2), HttpEngine, WebView, Ktor CIO
flutter_app/       Flutter test app (dart:io; cronet_http opt-in)
rn_app/            React Native test app (fetch; Conscrypt opt-in)
run_matrix.py      creates AVDs, boots them headless, runs every client, writes results/matrix.csv
heatmap.py         results/matrix.csv -> SVG heatmap (standard library only)
validate_tshark.py tshark cross-check of a capture against the mirror log and the CSV
```

1. `make -C server tls_mirror certs`. This creates a local test CA; its key stays in `server/certs/` and
   is gitignored. After new certs, copy `server/certs/ca.pem` into the three apps' `res/raw`
   (and `flutter_app/assets`) and rebuild.
2. Build the apps:
   - `cd android && ./gradlew assembleDebug`
   - `cd flutter_app && flutter build apk --release --dart-define=LIBMATRIX_FLUTTER_VERSION=3.50.1 --dart-define=CRONET_HTTP_VERSION=1.10.3`
   - `cd rn_app && npm install && cd android && ./gradlew assembleRelease`
3. Install the system images listed in `run_matrix.py` (`IMAGES`).
4. `python3 run_matrix.py --configs default,broad,hrr --repeat 3 --variants default,optin --pcap results/sample.pcap`
   (about 45 minutes for five images on an M-series Mac).
5. `python3 validate_tshark.py results/sample.pcap results/mirror.jsonl --matrix results/matrix.csv`

The mirror listens on 127.0.0.1 only and logs nothing but handshake fields, the request line and the
User-Agent of the test apps' own requests.
