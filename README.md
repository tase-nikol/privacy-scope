# PrivacyScope

[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.25798104.svg)](https://doi.org/10.5281/zenodo.25798104)

**Preview: please report problems.** This is an early version. Tell us what doesn't work:
[open an issue](https://github.com/tase-nikol/privacy-scope/issues).

PrivacyScope is a free, open-source Android app. It shows which of your apps protect what they send
with **quantum-safe** encryption, and which still use older encryption.

<p>
  <img src="docs/screenshots/home.png" width="240" alt="Home: a quantum-safe score of 66% and the apps that are least protected first">
  <img src="docs/screenshots/app-detail.png" width="240" alt="One app: its label, the reason, and what you can do">
  <img src="docs/screenshots/settings.png" width="240" alt="Settings: how long records are kept, delete all data, export for research">
</p>

## Why this matters

Your apps lock what they send with encryption. Someone who records those connections today can't read them.
But data recorded now could be kept for years and unlocked later, once large quantum computers exist.
Newer encryption ("quantum-safe") is built to prevent that. Many apps already use it, and many don't yet.

PrivacyScope **doesn't use quantum computers**. It checks whether your apps are ready for them.

## What the app does

- **Checks your apps' connections.** For each connection it notes which app made it, which service it
  went to, and what kind of lock (encryption) was agreed. It never looks inside.
- **Gives your phone a quantum-safe score:** the share of your apps' connections that are quantum-safe.
  Connections to banking, health and messaging services count more.
- **Labels each app:** *Quantum-safe*, *Partly quantum-safe*, *Not quantum-safe* or *Not checked yet*.
  It explains the label in one sentence, and suggests what you can do.
- **Gives a likely reason.** It looks at which networking code an app is built with, and your phone's
  versions, and says why the app probably got its label. This is a guess, and the app says so.
- **Shows permissions and destinations:** which permissions each app has, and which services it talks to.

<p>
  <img src="docs/screenshots/onboarding-1.png" width="200" alt="Welcome screen: see which apps keep your data safe for the future">
  <img src="docs/screenshots/onboarding-2.png" width="200" alt="Why PrivacyScope asks to be a VPN">
  <img src="docs/screenshots/onboarding-3.png" width="200" alt="Our privacy promise">
</p>

## Why it asks to be a VPN

To see how each app connects, without root, Android requires PrivacyScope to act as a VPN.
PrivacyScope's VPN works only inside your phone:

- Your apps' connections are not sent to us. They go straight to where they were going.
- It doesn't hide your location or change your connection.
- It can't read your messages, passwords or pages. They stay encrypted.
- Android shows a key icon while it's on. You can stop it at any time.
- Only one VPN can be on at a time. If you turn on another VPN, PrivacyScope stops checking until you
  start it again.

## Our privacy promise

- **Everything stays on your phone.** Nothing is sent anywhere unless you export it yourself.
- **Only the outside of each connection:** which app, which service, and what kind of lock. Never what's
  inside, and never full web addresses.
- **Deleted automatically** after 30 days, or sooner if you choose (1 or 7 days). You can delete
  everything at any time. Exporting saves the records to a folder you choose and then deletes them
  from the app; it asks you first.
- **No backups:** the records are excluded from cloud backup and from moving to a new phone.
- **No account, no ads, no analytics.**

You can check all of this: the code is open.

## Install

PrivacyScope isn't in the Play Store yet. You install the APK file yourself.

You need Android 8.0 or newer. PrivacyScope has been tested on Android 14 to 17 and
the Android 18 beta, on emulators.

1. On your phone, open the [Releases page](https://github.com/tase-nikol/privacy-scope/releases) and
   download `PrivacyScope-0.1.0-preview.apk`.
2. Open the downloaded file. If Android asks, allow your browser or file manager to install apps
   ("Install unknown apps"). You can turn this off again afterwards.
3. Open PrivacyScope, read the three short screens, and tap **Start checking**.
4. Android asks whether PrivacyScope may set up a VPN connection. Tap **OK**.
5. Use your phone as usual. Your score appears after a few connections.

**Check that the file is genuine (optional).** The release page lists a SHA-256 checksum for the APK.
The APK is signed with this certificate (SHA-256):

```
1C:B5:6A:2D:45:0C:78:AF:C8:68:A5:D1:AF:09:E1:57:57:8F:C4:DA:B8:CF:F7:42:D9:FF:0B:97:72:74:8F:F1
```

With the Android SDK: `apksigner verify --print-certs PrivacyScope-0.1.0-preview.apk`.

**To uninstall:** long-press the PrivacyScope icon and choose *Uninstall*. This deletes all its records.

## Known limits of this preview

- Only one VPN can run at a time: while another VPN app is on, PrivacyScope can't check.
- Some connections can't be read (for example, some newer kinds of web connections). They're left out of
  the score, not guessed.
- The "likely reason" comes from tests on emulators and one real phone. Your phone may differ.
- The tests behind the likely reasons used one test server over TCP: connections over QUIC (HTTP/3)
  weren't tested.
- Only one real phone was tested (OnePlus, Android 17). Other makers' phones may behave differently.
- It checks only how the key is agreed, not certificates. Certificates aren't quantum-safe anywhere yet.
- PrivacyScope shows the problem. It doesn't make apps quantum-safe.
- Which services count as banking, health or messaging is a small built-in list.

## For researchers and developers

- [Technical report](docs/report.md): which Android networking libraries use quantum-safe key
  exchange, on which Android versions, and why.
- [Developer cheat sheet](docs/cheatsheet.md): how to make your app's connections quantum-safe.
- `research/libmatrix/`: the test apps, the test server and all measurement data.
- **Export for research** (Settings): saves the records as two CSV files in a folder you choose, then
  deletes them from the app (it asks first). One row per connection: app, host name, port, time, TLS version, offered and selected key-exchange groups.
  The format is described in `research/paperA/README.md`.

Build from source: `./gradlew assembleDebug`. Unit tests: `./gradlew test`. Research code:
`cd research && python -m pytest`. Before a release: `python3 scripts/check_private.py --history`.

## Licence

- **Code** (the app, the research code, the test apps and server, scripts): GNU General Public
  License v3.0 only, see [LICENSE](LICENSE).
- **Report and data** (`docs/report.md`, `docs/cheatsheet.md`, `docs/screenshots/`, and the measurement
  results in `research/*/results/` and `research/paperA/validation/`): Creative Commons Attribution 4.0
  International, see [LICENSES/CC-BY-4.0.txt](LICENSES/CC-BY-4.0.txt). App icons in the screenshots
  belong to their owners.

Third-party libraries keep their own licences.

## Cite

DOI: [10.5281/zenodo.25798104](https://doi.org/10.5281/zenodo.25798104). See also [CITATION.cff](CITATION.cff); GitHub shows a
"Cite this repository" button for it.
