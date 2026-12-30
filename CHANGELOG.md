# Changelog

## 0.1.0-preview: 30/12/2026

**Preview: please report problems.** This is the first public version. Some things will be rough.
Please tell us what doesn't work, on which phone and Android version:
<https://github.com/tase-nikol/privacy-scope/issues>.

Download: `PrivacyScope-0.1.0-preview.apk` on the Releases page. Android 8.0 or newer.
Signing certificate SHA-256:
`1C:B5:6A:2D:45:0C:78:AF:C8:68:A5:D1:AF:09:E1:57:57:8F:C4:DA:B8:CF:F7:42:D9:FF:0B:97:72:74:8F:F1`

### The app

- Checks which of your apps use quantum-safe encryption, using an on-phone VPN that never sends
  your traffic anywhere and never reads what's inside it.
- Home: a phone-wide quantum-safe score, and your apps with the least protected first.
- Each app: a label (Quantum-safe, Partly quantum-safe, Not quantum-safe, Not checked yet), one
  sentence on why, what you can do, and a likely reason based on the networking code the app is
  built with. Technical details are folded away.
- Short introduction on first start: what the app does, why it needs to be a VPN, the privacy promise.
- Settings: keep records for 1, 7 or 30 days; delete all data; export for research (CSV). Export
  deletes the exported records from the app, and asks first.
- Permissions and destinations for each app.
- A quiet notification while checking is on. If Android stops checking, a background check (about
  every 15 minutes) starts it again, as long as you still allow the VPN.
- Records stay in the app's private storage, are excluded from backups, and are deleted after export
  or after the retention period.

### Research

- Technical report (`docs/report.md`) and developer cheat sheet (`docs/cheatsheet.md`).
- Measurement of ten Android HTTP client stacks on Android 14 to 18 beta emulators, confirmed on a
  real Android 17 phone (`research/libmatrix/`).

### Known issues

- Only one VPN can run at a time. While another VPN app is on, PrivacyScope can't check.
- The likely-reason rules come from emulators and one phone. Some component versions are untested,
  and the app says "can't tell" for them.
- The list of banking, health and messaging services that count more in the score is small.
- On some phones, Android may stop background apps aggressively. Checking then restarts at the
  next background check, which took up to about 20 minutes in our tests.
