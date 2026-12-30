# Paper A: handshake export format

The app stores one record per TLS/QUIC handshake in its private database while capturing. "Export
handshakes (CSV)" on the Capture tab writes two files into a folder the user picks, then deletes the
exported records from the app:

- `privacyscope-handshakes-<yyyyMMdd-HHmmss>Z.csv`: one row per handshake (columns below);
- `privacyscope-capture-events-<yyyyMMdd-HHmmss>Z.csv`: when capture ran (see "Capture events").

The app never uploads either file. Records not exported are deleted after 30 days. The formats are
produced by `app/src/main/java/app/privacyscope/export/HandshakeCsv.kt` and `CaptureEventCsv.kt`;
change them together with this file.

Encoding UTF-8, RFC 4180 (header row, CRLF line ends, fields quoted only when needed).

| Column | Meaning |
|---|---|
| `timestamp_utc` | Flow start, ISO-8601 UTC. |
| `timestamp_ms` | Same instant, Unix epoch milliseconds. |
| `app_package` | Package of the owning app. `uid:<n>` if only the uid was resolved, `unknown` if not even that. For shared-UID apps this is the first package only. |
| `host` | SNI if present, else the name the app resolved via DNS, else the destination IP. |
| `host_source` | `sni`, `dns` or `ip`. |
| `dst_ip` | Destination IPv4 address. |
| `dst_port` | Destination port. |
| `transport` | `tcp` (TLS) or `quic` (UDP). |
| `tls_version` | `TLS1.3`, `TLS1.2` or hex; empty if no ServerHello was seen. |
| `offered_groups` | Named groups in the first ClientHello (supported_groups and key shares), `;`-separated hex. GREASE removed. |
| `selected_group` | Group of the real ServerHello key share, hex. Empty if none. Never the group requested by a HelloRetryRequest. |
| `hello_retry` | `true` if a HelloRetryRequest was seen. Empty if there is no handshake view. |
| `retry_requested_group` | Group the server asked for in the HelloRetryRequest. |
| `ech` | `true` if the ClientHello carried an Encrypted Client Hello extension (Chrome sends a GREASE one in most hellos). |
| `ech_kind` | `none`, `grease`, `real` or `unverified`. `real`: the SNI is an ECH public name seen in a DNS HTTPS record. `grease`: the SNI's HTTPS record was seen and has no ECH config. `unverified`: the DNS answer was not seen (DNS over HTTPS, cached, or resolved before capture). Empty without a ClientHello. |
| `handshake_state` | `COMPLETE`, `IN_PROGRESS`, `TRUNCATED`, `NOT_TLS`, `MALFORMED` or `ABORTED`. |
| `pq_label` | `PQ_PROTECTED`, `PQ_CAPABLE_NOT_USED`, `CLASSICAL_ONLY`, `UNKNOWN`; empty while `IN_PROGRESS`. |
| `legacy_draft` | With `PQ_PROTECTED` only: `true` if the obsolete Kyber draft group was used. |
| `unknown_reason` | With `UNKNOWN` only: `TRUNCATED`, `NOT_TLS`, `MALFORMED`, `NO_KEY_SHARE`, `QUIC_NOT_PARSED`, etc. |

Group codes: `0x11ec` X25519MLKEM768, `0x11eb` SecP256r1MLKEM768, `0x6399` X25519Kyber768Draft00 (legacy),
`0x001d` X25519, `0x0017` secp256r1. The extra ML-KEM codes the classifier treats as post-quantum
(`0x11ed`, `0x0200`-`0x0202`) are still to be verified against the IANA registry.

## Capture events

Columns `timestamp_utc`, `timestamp_ms`, `event`, `detail`. Use them to tell "no handshakes" from "not
capturing": coverage runs from a `START` to the next `STOP`, `REVOKED` or `UNEXPECTED_END`.

| event | detail | Meaning |
|---|---|---|
| `START` | `user`, `always_on`, `restart`, `watchdog`, `after_update`, `after_export`, `after_delete` | Capture began: from the app, by the system's always-on VPN, by Android restarting the service after the process died, by the app's 15-minute check after Android did not restart it, or right after the app was updated (an update stops the process). `after_export` / `after_delete`: capture was already running when the previous export was taken, or when the user deleted all data in Settings; coverage before that mark is not in this export. |
| `STOP` | `user`, `force_stop` | The user stopped capture, in the app or with Force stop in Android's settings (`force_stop`: timestamp from Android's exit record, Android 11+; on older versions a force-stop shows as `UNEXPECTED_END`). |
| `REVOKED` | | Another VPN took over, or VPN permission was withdrawn. |
| `UNEXPECTED_END` | `process_died`, `service_destroyed` | Capture ended without a stop. For `process_died` the timestamp is the last heartbeat (written every 30 s), so the real end is up to 30 s later: the gap is never understated. |
| `RESTART_BLOCKED` | who tried (`watchdog: …` for the 15-minute check) | An automatic restart was refused because VPN consent is no longer the app's. |
| `ESTABLISH_FAILED` | who tried | The VPN interface could not be created. |
| `EXPORT` | `capture_running` or empty | The records up to here were exported. Always the last row of an events file. |

Handshakes are saved within about a second of the ServerHello (or of the flow closing), so a process kill
loses at most the last second. Handshakes still in progress when capture stops are saved as
`IN_PROGRESS` with an empty `pq_label`; an export taken during capture leaves out the ones still in progress.

## What is and is not in the file

- Not included: flows stopped by a blocking rule (they were not connections), DNS lookups, and UDP that is
  not QUIC (UDP/443 whose Initial could not be read is included as `UNKNOWN`/`QUIC_NOT_PARSED`).
- Each export holds what was stored since the previous export, from any number of capture sessions, minus
  anything older than 30 days. Records are only what the columns show: no payloads, byte counts or URLs.
- IPv4 only: IPv6 traffic is not captured.
- ECH does not change the label: it comes from the ServerHello's selected group. With real ECH
  (`ech_kind = real`) the host is the ECH public name (e.g. `cloudflare-ech.com`), not the site, and
  `offered_groups` is from the outer hello. Report real-ECH rows separately, or check that excluding
  them does not change a result.
- `ech_kind` depends on the app's DNS going through the capture. Apps that use DNS over HTTPS give
  `unverified`; so can a name resolved before capture started.
- A QUIC ClientHello that spans several Initial datagrams is only complete once all of them were seen.

## Label validation (29/12/2026)

Emulator (Android 16 / API 36), Chrome plus Play Store, Play services and YouTube, about 15 test sites.
Host-side capture (`tcpdump` on the Mac, ports 443) compared with the app's export of the same session
(`research/paperA/validation/validation-2026-12-29.csv`; the tshark comparison is
`validation-2026-12-29-tshark.csv` beside it). The capture itself was deleted afterwards (it also held
unrelated host traffic); anonymised single-connection fixtures are in `app/src/test/resources/pcap/`.

| Check | TCP | QUIC |
|---|---|---|
| `validate_tshark.py` (tshark 5.0.1 dissectors only; groups, HRR, label) | 77/77 agree | 35/35 agree |
| `validate_pcap.py` (independent Python parser, TCP only) | 77/77 agree | not covered |
| Hand check in Wireshark (key_share group vs label) | 5/5 agree (TCP and QUIC combined) | |

One export row (`mtalk.google.com:5228`) was outside the capture filter. Clock offset phone→host: +6.95 s.
Limits: 75 of 78 TCP rows are Chrome; one HelloRetryRequest case; no real-ECH connection in this sample.
