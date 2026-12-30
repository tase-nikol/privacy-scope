# Which Android HTTP clients negotiate post-quantum key exchange?

**A measurement of ten client stacks on Android 14 to 18 beta, with a real-phone confirmation**

Tasos Nikolaou · PrivacyScope project · version 0.1.0-preview, 30/12/2026

*Preview: please report problems at <https://github.com/tase-nikol/privacy-scope/issues>.*
*This report and its data are licensed under CC BY 4.0. The code is licensed under GPL-3.0.*

Claims marked **TODO-CHECK** rely on outside sources that still have to be checked and cited before this
report is cited or submitted anywhere.

---

## 1. The question

TLS connections recorded today can be stored and decrypted later if their key exchange is broken. A
large quantum computer running Shor's algorithm would break the elliptic-curve key exchanges in use
today (X25519, P-256). This is the "harvest now, decrypt later" threat **[TODO-CHECK: cite a standard
description, e.g. NIST or NCSC guidance, and Mosca's risk framing]**. The defence is a key exchange
that also resists quantum attacks. On the web this is now a hybrid of X25519 and ML-KEM-768
(`X25519MLKEM768`, TLS group 0x11EC) **[TODO-CHECK: cite FIPS 203 (ML-KEM, NIST, 2024) and the IETF
draft defining X25519MLKEM768 and its code point]**.

On Android, an app doesn't choose its key exchange directly. It chooses an HTTP client (OkHttp,
Cronet, WebView, Flutter's `dart:io`, and others). Each client sits on a TLS implementation that comes
from somewhere: Android itself, a Google Play-updated component, or a copy bundled in the app. So
the same app can be quantum-safe on one phone and not on another.

We asked three questions:

1. Which common Android HTTP clients offer and negotiate `X25519MLKEM768` by default, on which Android
   versions?
2. What decides the result: the app's choice of library, the Android release, or a component that
   updates separately?
3. Where the default isn't quantum-safe, what can an app developer do about it?

The answers feed the PrivacyScope app. It measures each installed app's real connections on the
user's phone. It uses this study's results to give a *likely reason* for each app's label.

## 2. Method

### 2.1 Clients

We built three small test apps. Each makes one HTTPS GET request with one client and reports what
it used. Library versions are pinned.

| Client | Version | TLS underneath |
|---|---|---|
| HttpsURLConnection | platform | Android's Conscrypt (Mainline module) |
| OkHttp | 5.5.1 | Android's Conscrypt, through the platform `SSLSocket` |
| OkHttp + Conscrypt (bundled) | 5.5.1 + Conscrypt 2.10.0 | Conscrypt's own BoringSSL, inside the app |
| Cronet, Play services provider | play-services-cronet 18.1.1 | Chromium's network stack, delivered by Google Play services |
| Cronet, bundled | cronet-bundled 500.1.0 (Chromium 155) | Chromium's network stack, inside the app |
| HttpEngine | platform (Android 14+) | Chromium's network stack, as an Android Mainline component |
| WebView | Android System WebView | Chromium, updated through the Play Store |
| Ktor, CIO engine | 3.6.3 | Ktor's own Kotlin TLS implementation |
| Flutter `dart:io` HttpClient | Flutter 3.50.1, Dart 3.14.0 | Dart's bundled BoringSSL |
| React Native `fetch` | 0.89.1 (OkHttp 4.9.2) | Android's Conscrypt, through OkHttp |

We also tested the documented opt-ins:
- `SSLParameters.setNamedGroups` for HttpsURLConnection and OkHttp, applied through a wrapping
  `SSLSocketFactory`;
- a bundled Conscrypt for React Native;
- `package:cronet_http` 1.10.3 for Flutter.

### 2.2 Test server

`tls_mirror` is a small C server on OpenSSL that accepts one TLS connection at a time. For each
connection it records the cleartext handshake fields: offered groups, key-share groups, the selected
group, whether a HelloRetryRequest was sent, TLS version, and the request line and User-Agent of the
test apps' own requests. It runs with three group settings:

| Setting | Server groups (OpenSSL syntax) | Purpose |
|---|---|---|
| default | `X25519MLKEM768:X25519` | hybrid or X25519 only |
| broad | `X25519MLKEM768:X25519:secp256r1:secp384r1` | also P-256 and P-384, as many public servers allow |
| hrr | `X25519MLKEM768/X25519:secp256r1:secp384r1` | prefers ML-KEM even if that needs a HelloRetryRequest |

The server listens on the host's loopback interface only. Emulators reach it at `10.0.2.2`. The
phone reached it over USB through `adb reverse`, at `127.0.0.1`. The test apps trust a local test CA.
Its private key never leaves the host and is not in the repository.

### 2.3 Devices and component versions

Five emulator images (`google_apis_playstore`, arm64), all run on 30/12/2026, plus one real phone:

| Device | Build | Security patch | Conscrypt module | WebView | HttpEngine | Play services (Cronet provider) |
|---|---|---|---|---|---|---|
| Android 14 emulator (API 34) | UE1A.230829.036.A4 | 05/09/2023 | 340818082 | 113.0.5672.136 | 114.0.5735.84 | 26.49.34 (159) |
| Android 15 emulator (API 35) | AE3A.240806.036 | 05/09/2024 | 350820300 | 124.0.6367.219 | 121.0.6167.71 | 24.23.35 (126), then 26.49.34 (159) |
| Android 16 emulator (API 36) | BP22.250325.006 | 05/04/2025 | 360526000 | 133.0.6943.137 | 133.0.6876.3 | 25.07.34 (133), then 159 |
| Android 17 emulator (API 37) | CE2A.260420.051.A2 | 05/08/2026 | 370546200 | 145.0.7632.218 | 147.0.7727.45 | 26.49.34 (159) |
| Android 18 beta 2 emulator (API 38, 16 KB pages) | DP21.261204.009 | 05/12/2026 | 380299999 | 157.0.8103.50 | 159.0.8154.76 | 26.44.32 (159) |
| **OnePlus CPH2645, Android 17** | CPH2645_17.0.1.200(EX01) | 01/12/2026 | 370549380 | 159.0.8154.107 | 147.0.7727.132 | 26.49.34 (159) |

Google Play services updated itself on some emulators during the run. Every result row records the
provider version that was actually used.

**Real-phone confirmation.** To check that emulator results carry over to a real device, we repeated
the whole default-server matrix on a OnePlus CPH2645. The phone ran Android 17 with security patch
01/12/2026 and the July 2026 Google Play system update (module metadata 2026-07-01). It had a newer
Conscrypt module, WebView and HttpEngine build than the Android 17 emulator (table above). Every
client and every opt-in ran 3 times, 42 runs in total. **All 42 runs matched the Android 17 emulator:**
the same label, the same offered groups and the same selected group. The test apps were uninstalled
afterwards.

### 2.4 Procedure

A script (`research/libmatrix/run_matrix.py`) installs the apps and runs each client in a fresh
process. It starts the client with an intent that carries a run id. The app puts the run id in its
request, so the server log can be matched to the run. The app also reports the library version and
the device's component versions. On emulators, each cell ran 3 times with the default server and
once with each other setting: 350 rows. On the phone it ran 3 times with the default server: 42 rows.

Each connection gets a label from the server's view of the handshake:

| Label | Rule |
|---|---|
| PQ_PROTECTED | the server selected a hybrid ML-KEM group |
| PQ_CAPABLE_NOT_USED | the client offered an ML-KEM group, the server selected a classical group |
| CLASSICAL_ONLY | no ML-KEM group offered, a classical group selected |
| UNKNOWN | no completed handshake |

## 3. Validation

- **Server against a reference client.** The server was tested against OpenSSL `s_client` with known
  groups: hybrid, X25519 only, a forced HelloRetryRequest, TLS 1.2, and no shared group. The runner's
  labelling, chunk reassembly and connection matching have unit tests.
- **Independent dissector.** tshark 5.0.1 read a loopback capture of the whole emulator run, port 8443
  only. For all 339 connections that had a ClientHello, tshark and the server agree on the offered
  groups, key-share groups, selected group and HelloRetryRequest. All 314 labels recomputed from the
  tshark fields agree with the result table. As a control, we planted errors in a copy of the results
  and in a copy of the server log; the check found both.
- **Repeats.** Every default-server cell ran 3 times. All repeats agreed, except where Google Play
  services updated itself mid-run (section 4, note 2).
- **Phone.** The phone run was checked against the server log. No packet capture was taken for it.

PrivacyScope's own on-device classifier was validated separately against tshark on an emulator
session: 77 of 77 TCP and 35 of 35 QUIC handshakes agreed (`research/paperA/README.md`).

## 4. Results

PQ = PQ_PROTECTED (X25519MLKEM768 selected). CL = CLASSICAL_ONLY (X25519 selected, no ML-KEM offered).
Default server. Each cell: 3 runs, all agreeing unless noted.

| Client (variant) | Android 14 | Android 15 | Android 16 | Android 17 | Android 17 phone | Android 18 beta 2 |
|---|---|---|---|---|---|---|
| HttpsURLConnection | CL | CL | CL | CL | CL | **PQ** |
| HttpsURLConnection + `setNamedGroups` | fails¹ | fails¹ | fails¹ | **PQ** | **PQ** | **PQ** |
| OkHttp 5.5.1 | CL | CL | CL | CL | CL | **PQ** |
| OkHttp 5.5.1 + `setNamedGroups` | fails¹ | fails¹ | fails¹ | **PQ** | **PQ** | **PQ** |
| OkHttp + Conscrypt 2.10.0 (bundled) | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |
| Cronet, bundled (Chromium 155) | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |
| Cronet, Play services provider | **PQ**² | CL ×1, PQ ×2² | **PQ**² | **PQ** | **PQ** | **PQ** |
| HttpEngine | CL (114) | CL (121) | **PQ** (133) | **PQ** (147) | **PQ** (147) | **PQ** (159) |
| WebView | CL (113) | CL (124) | **PQ** (133) | **PQ** (145) | **PQ** (159) | **PQ** (157) |
| Ktor 3.6.3, CIO | fails³ | fails³ | fails⁴ | fails³ | fails³ | fails³ |
| Flutter `dart:io` | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |
| Flutter + `cronet_http` | **PQ** | PQ ×2, timeout ×1² | **PQ** | **PQ** | **PQ** | **PQ** |
| React Native `fetch` | CL | CL | CL | CL | CL | **PQ** |
| React Native + Conscrypt | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** | **PQ** |

Notes:

1. `SSLParameters.setNamedGroups` is in the SDK stubs from API 34, but the method is missing at
   runtime before Android 17 (`NoSuchMethodError`). HttpsURLConnection fails before connecting. OkHttp
   opens the TCP connection first, so the server sees a connection with no ClientHello.
2. Google Play services updated itself during the run, for example on Android 15 from 24.23.35 (Cronet
   provider 126) to 26.49.34 (provider 159). Provider 126 was classical and 159 was PQ. The Flutter
   timeout happened during that update.
3. Ktor's CIO engine speaks TLS 1.2 only, and offers only P-256 and P-384. It can't connect to a server
   that accepts only X25519MLKEM768 and X25519. With the broad setting it connects with TLS 1.2 and
   P-256 (classical).
4. On the freshly created Android 16 emulator, CIO closed the connection before sending a ClientHello,
   with every server setting. On an older Android 16 emulator with the same build, it behaved as on
   the other versions. The cause is not identified.

**Other server settings.**
- With the broad setting, results are the same except that Ktor CIO connects (classical).
- With the hrr setting, no client triggered a HelloRetryRequest. Every client that offers ML-KEM
  also sends an ML-KEM key share, and the classical clients don't offer it at all.
- So no run produced PQ_CAPABLE_NOT_USED. Against a server that supports ML-KEM, "offered" and "used"
  coincide on Android today.

### 4.1 What decides the result

| Where the TLS comes from | Clients | Result | Decided by |
|---|---|---|---|
| Bundled in the app | OkHttp + Conscrypt, bundled Cronet, Flutter `dart:io` | PQ on every version tested | the app developer |
| Android's platform TLS | HttpsURLConnection, OkHttp, React Native | classical up to Android 17, PQ on the Android 18 beta | the Conscrypt module and Android release |
| Play-delivered Chromium | WebView, Play services Cronet, HttpEngine | classical at Chromium 126 and earlier, PQ at 133 and later | the component version on the phone |
| Own TLS without ML-KEM | Ktor CIO | never PQ | the library |

For Play-delivered Chromium, versions 127 to 132 weren't available to test, so the switch point is
only known to lie in that range. Desktop Chrome enabled a hybrid post-quantum key exchange by default
earlier than our Android data shows for WebView and Cronet **[TODO-CHECK: cite the Chrome release that
enabled X25519Kyber768 by default, the one that switched to X25519MLKEM768, and any documentation of the
Android WebView and Cronet rollout]**.

The platform result is decided by Android's Conscrypt Mainline module. Google Play system updates can
update that module on existing phones **[TODO-CHECK: cite Android documentation that Conscrypt is an
updatable Mainline module]**. The phone's July 2026 system update (module 370549380) was still
classical. The Android 18 beta module (380299999) was PQ. Whether a later system update brings PQ to
Android 17 or older phones is an open question. PrivacyScope labels module versions between those two
as "untested" and doesn't guess.

## 5. Recommendations for app developers

These follow from the results above. A one-page version is in [cheatsheet.md](cheatsheet.md).

1. **Using OkHttp, HttpsURLConnection or React Native?** On Android 17 and earlier your connections are
   classical by default. Pick one of these:
   - **Bundle Conscrypt** (2.10.0 tested) and install it as the first security provider, or give it to
     OkHttp. This was PQ on every Android version we tested. It adds a native library to the APK.
   - **On Android 17 and later**, call `SSLParameters.setNamedGroups` with `X25519MLKEM768` first, then
     your classical groups. Guard it with a version check: the method is missing at runtime on Android
     16 and earlier, and the call fails there.
   - React Native: supply an OkHttp client that uses Conscrypt through
     `OkHttpClientProvider.setOkHttpClientFactory`.
2. **Using Cronet?** A bundled Cronet based on Chromium 133 or later is PQ everywhere. The Play services
   provider is PQ once the phone's Play services ships provider 133 or later. Older phones may still
   have an older one.
3. **Using WebView or HttpEngine?** Nothing to do in the app. The result depends on the phone's WebView
   or Mainline version. Recent versions are PQ.
4. **Using Flutter?** `dart:io` HttpClient is already PQ. `cronet_http` is PQ when Play services is
   recent.
5. **Using Ktor's CIO engine?** It can't negotiate ML-KEM, and has no setting for it. Use an engine on a
   PQ-capable stack, for example Ktor's OkHttp engine with Conscrypt **[TODO-CHECK: confirm the Ktor
   OkHttp engine honours a custom OkHttp client with Conscrypt]**.
6. **Run the servers too.** A client that offers ML-KEM only gets it from a server that supports it.
   Enable `X25519MLKEM768` on your own servers and CDN. Every PQ client we saw sends an ML-KEM key
   share, so no extra round trip is needed **[TODO-CHECK: cite current server and CDN support]**.
7. **Check, don't assume.** Point your app at a server like `tls_mirror` (`research/libmatrix/server`)
   and read the selected group. Or watch your app's connections with PrivacyScope on a real phone.

## 6. Limitations

- **TCP to an IP address only.** Every request went to one server by IP address, over TLS on TCP with
  HTTP/1.1. There was no SNI, so no Encrypted Client Hello (ECH), and no per-host behaviour.
  Cronet and WebView use QUIC and HTTP/3 where a server advertises it. Their QUIC handshakes were not
  measured here.
- **One server implementation.** Labels describe what happened against this OpenSSL server. A client
  that offers only classical groups gets a classical group from any server. A client that offers
  ML-KEM gets it only where the server supports it.
- **Emulators plus one phone.** Emulator images ship their own component versions, and don't update
  WebView without a Play sign-in. The single real phone confirmed Android 17 for one manufacturer and
  one set of component versions. Other manufacturers, and phones with older Play components, weren't
  tested.
- **Untested version ranges.** Chromium 127 to 132, Conscrypt modules between 370549380 and 380299999,
  and bundled Conscrypt before 2.10.0 weren't measured.
- **Default configurations.** Apps can change TLS settings in ways we didn't test, for example custom
  `SSLSocketFactory` chains, certificate pinning libraries or proxies.
- **Android 18 is a beta** (beta 2, 16 KB page image). Its behaviour may change before release.
- **One unexplained failure** (Ktor CIO on the fresh Android 16 emulator, note 4).

## 7. Related work

- **Post-quantum TLS standards.** NIST standardised ML-KEM as FIPS 203 **[TODO-CHECK]**. The IETF TLS
  working group's hybrid design and the X25519MLKEM768 code point **[TODO-CHECK: cite
  draft-ietf-tls-hybrid-design and draft-ietf-tls-ecdhe-mlkem, with current status]**.
- **Deployment on the web.** Browser vendors and CDNs have reported large shares of HTTPS traffic using
  hybrid post-quantum key exchange **[TODO-CHECK: cite Cloudflare Radar or Cloudflare's published adoption
  figures, and Chrome's announcements]**. Internet-wide scans have measured server support **[TODO-CHECK:
  find and cite a peer-reviewed scan of server-side ML-KEM support]**. These works measure browsers and
  servers. This report measures Android app networking libraries.
- **TLS in Android apps.** Earlier studies examined how Android apps use TLS, including certificate
  validation errors and the libraries apps rely on **[TODO-CHECK: cite Fahl et al., "Why Eve and Mallory
  Love Android", CCS 2012; Razaghpanah et al., "Studying TLS Usage in Android Apps", CoNEXT 2017]**.
  Their measurements predate post-quantum key exchange.
- **On-device traffic measurement.** VPN-based tools observe app traffic on Android without root:
  PCAPdroid, NetGuard, TrackerControl and RethinkDNS **[TODO-CHECK: cite project pages or papers;
  TrackerControl has an academic paper]**, and the Lumen Privacy Monitor **[TODO-CHECK]**. PrivacyScope
  uses the same `VpnService` approach. It reads only cleartext handshake metadata and doesn't decrypt.
- **Post-quantum libraries.** Open Quantum Safe (liboqs, oqs-provider) offers experimental
  post-quantum TLS for OpenSSL **[TODO-CHECK]**. BoringSSL, which underlies Chromium, Conscrypt and
  Dart, supports X25519MLKEM768 **[TODO-CHECK: version and date]**.

## 8. Data and reproduction

Everything is in the repository (`research/libmatrix/`):

| Item | Location |
|---|---|
| Emulator results | `results/matrix.csv` (350 rows), `results/mirror.jsonl`, `results/device-*.json` |
| Phone results | `results/phone-android17/` (42 rows) |
| Validation | `validate_tshark.py`, `results/sample.pcap` (loopback, test server only) |
| Code | `server/` (test server), `android/`, `flutter_app/`, `rn_app/` (test apps), `run_matrix.py` (runner) |

Steps are in `research/libmatrix/README.md`. A full emulator run takes about 45 minutes on an M-series
Mac. For a phone: `run_matrix.py --serial <usb serial> --images phone --device-label "…" --url
https://127.0.0.1:8443/mirror --reverse`.
