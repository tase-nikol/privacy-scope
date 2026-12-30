# PrivacyScope

Open-source Android app that shows users what their apps access, where they send data, and how exposed each app's traffic is to future quantum decryption ("harvest now, decrypt later").

This repository also holds the research code for two papers:
- **Paper A**: device-side measurement of post-quantum TLS adoption in Android app traffic.
- **Paper B**: validation note comparing classical and quantum leakage measures on synthetic telemetry.

## Ground rules

- The app does NOT use quantum computing and must never claim to. "Quantum" in the UI means only "exposure to future quantum decryption".
- Never decrypt, intercept or MITM app traffic. Read only cleartext handshake metadata (ClientHello, ServerHello, QUIC Initial).
- No network uploads of user data. Everything stays on the device unless the user exports it.
- Log the minimum: app package, destination host/IP, port, timestamp, TLS version, offered groups, selected group. No payloads, no URLs beyond SNI.
- Stored records live only in app-private storage (no backup or device transfer) and are deleted after export or after 30 days. Capture start/stop events hold timestamps and event types only.
- Prefer small, reviewable changes. Write tests for every parser.

## Tech stack

- Kotlin, Jetpack Compose, minSdk 26, targetSdk latest stable.
- Local packet capture via `VpnService` (no root).
- Room for local storage.
- Python 3 (`research/`) for analysis and Paper B: numpy, scipy, pandas, matplotlib, QuTiP or plain numpy for density matrices.
- No Rust backend unless a clear need appears.

## Repository layout

```
app/                      Android app (Kotlin)
  capture/                VpnService, packet loop, flow tracking
  tls/                    ClientHello / ServerHello parsers
  quic/                   QUIC Initial decryption + parsing
  readiness/              PQ classification and per-app scoring
  permissions/            Permission audit
  trackers/               Tracker / domain classification
  ui/                     Compose screens
research/
  paperB/                 Validation experiment notebooks
  paperA/                 Measurement scripts, analysis, figures
  data/                   Exported handshake datasets (gitignored if large)
docs/
```

## Core feature: post-quantum readiness

For every TLS 1.3 connection, classify:

| Label | Condition |
|---|---|
| PQ_PROTECTED | ServerHello key_share group is a hybrid ML-KEM group |
| PQ_CAPABLE_NOT_USED | The visible ClientHello offered an ML-KEM group, server selected a classical group |
| CLASSICAL_ONLY | No ML-KEM group offered in the visible ClientHello, server selected a classical group |
| UNKNOWN | No ServerHello (truncated or aborted handshake, malformed, not TLS, unparsed protocol) |

ECH does not make a connection UNKNOWN: classify from the ServerHello's selected group, which is
cleartext either way. With real ECH only the outer ClientHello is visible, so "offered" means
offered in the outer hello. Export the `ech` flag and tell GREASE ECH from real ECH where possible
(`ech_kind`: real when the SNI is an ECH public name seen in a DNS HTTPS record, grease when the
SNI's HTTPS record was seen without an ECH config, otherwise unverified).

Named groups (IANA TLS Supported Groups registry; verify before release):
- `0x11EC` X25519MLKEM768 (hybrid, current standard)
- `0x11EB` SecP256r1MLKEM768 (hybrid)
- `0x6399` X25519Kyber768Draft00 (obsolete draft; label as PQ but flag as legacy)
- `0x001D` X25519, `0x0017` secp256r1 (classical)

Per-app score = share of connections that are PQ_PROTECTED, weighted by destination sensitivity (health, finance, messaging > analytics > CDN/static).

Notes:
- TLS records may split a ClientHello across TCP segments: reassemble before parsing.
- QUIC: derive Initial keys from the Destination Connection ID (RFC 9001), decrypt the Initial packet, then parse the CRYPTO frames for the ClientHello.
- HelloRetryRequest changes the selected group: handle it.
- A TLS 1.3 ServerHello without a key share (PSK-only resumption) has no key exchange to judge: UNKNOWN.

## Other app features

- Permission audit: granted dangerous permissions per app (PackageManager).
- Destinations and trackers: per-app domains from SNI/DNS, matched against an open tracker list (check the list's licence).
- Blocking: per-app and per-domain rules in the VPN loop.
- Research before building live microphone/camera/location monitoring: third-party apps have limited access to other apps' sensor usage on modern Android. Report what is actually possible.

## Reference projects (study, check licences before reusing code)

PCAPdroid, NetGuard, TrackerControl, RethinkDNS. All are GPL: do not copy code unless PrivacyScope is also GPL.

## Paper B: validation experiment

In `research/paperB/`:
1. Synthetic secret X in {0,1}; observation Y = histogram of packet sizes, with P(y|0), P(y|1).
2. Classical measures: total variation, mutual information, min-entropy leakage, maximal leakage.
3. Diagonal encoding rho_x = sum_y P(y|x)|y><y|: compute trace distance, von Neumann entropy, Holevo information, maximal quantum leakage. Assert they equal the classical values (numerical tolerance 1e-10).
4. Amplitude encoding |psi_x> = sum_y sqrt(P(y|x))|y>: compute the same measures, show they exceed the classical values, and explain why that is an encoding artefact.
5. Sweep distributions; produce figures and a results table.

## Paper A: measurement

In `research/paperA/`:
- Export format from the app: one row per TLS/QUIC handshake (CSV or Parquet).
- Analysis: PQ share per app, per destination, over time; offered vs negotiated; breakdown by app category.
- All figures reproducible from a single script.

## Commands

- Build: `./gradlew assembleDebug`
- Unit tests: `./gradlew test`
- Research: `cd research && python -m pytest`