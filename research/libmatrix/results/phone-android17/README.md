# libmatrix on a real Android 17 phone

Run 30/12/2026 over USB: the phone reached the mirror on the Mac through `adb reverse tcp:8443`
(`https://127.0.0.1:8443/mirror`); the mirror stayed on loopback. Server groups `X25519MLKEM768:X25519`
(default config), every client and opt-in 3 times: 42 runs. The test apps were uninstalled afterwards.

```
python3 run_matrix.py --serial <usb serial> --images phone --device-label "Android 17 (OnePlus CPH2645)" \
    --url https://127.0.0.1:8443/mirror --reverse --variants default,optin --repeat 3 --out results/phone-android17
```

## Device

| | Phone | Android 17 emulator (`results/device-api37.json`) |
|---|---|---|
| Model | OnePlus CPH2645 | sdk_gphone64_arm64 |
| Build | CPH2645_17.0.1.200(EX01), UKQ1.231108.001 | CE2A.260420.051.A2 |
| Security patch | 2026-12-01 | 2026-08-05 |
| Google Play system update | 2026-07-01 (modulemetadata 371559000) | not recorded |
| Conscrypt module | 370549380 | 370546200 |
| WebView | com.google.android.webview 159.0.8154.107 | 145.0.7632.218 |
| HttpEngine (Chromium) | 147.0.7727.132 | 147.0.7727.45 |
| Play services | 26.49.34 (260400-1044288524) | 26.49.34 (260400-1044288524) |
| Play services Cronet provider | 159.0.8154.58 | 159.0.8154.58 |

## Results

Every run on the phone has the same label, offered groups and selected group as the emulator, in all 3 repeats.

| Client | Default | Opt-in |
|---|---|---|
| HttpsURLConnection | CL | PQ (`setNamedGroups`) |
| OkHttp 5.5.1 | CL | PQ (`setNamedGroups`) |
| OkHttp + Conscrypt 2.10.0 | PQ | |
| Cronet, Play services provider | PQ | |
| Cronet, bundled (Chromium 155) | PQ | |
| HttpEngine | PQ | |
| WebView | PQ | |
| Ktor 3.6.3 CIO | fails (offers only P-256/P-384, TLS 1.2) | |
| Flutter `dart:io` | PQ | PQ (`cronet_http`) |
| React Native `fetch` | CL | PQ (Conscrypt) |

Data: `matrix.csv` (42 rows), `mirror.jsonl`, `device-phone.json`, `heatmap.svg`.
