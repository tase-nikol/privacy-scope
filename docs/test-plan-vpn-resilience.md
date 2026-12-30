# Test plan: VPN resilience and battery

Checks that capture keeps working through network changes, reboots and process kills, that it never
leaves the device silently uncaptured *or* silently offline, and what it costs in battery.

All automated steps are in `scripts/vpn-resilience.sh` (run from the repo root on the computer with adb).
Set `ADB=/path/to/adb` if adb is not on PATH, and `SERIAL=<id>` if more than one device is attached.

## How a result is measured

| Check | How |
|---|---|
| Capture up | `dumpsys connectivity` lists `VPN CONNECTED extra: VPN:app.privacyscope` |
| Probe through the tunnel | HTTP `HEAD` to `one.one.one.one:80` with `nc` from the device shell succeeds **and** the `tun0` byte counters (`/proc/net/dev`) increase. The shell (uid 2000) is routed through the VPN like any app. |
| Direct (leak / fail-open) | the probe succeeds but `tun0` does not move (or does not exist) |
| Offline | the probe fails |
| Same process | `pidof app.privacyscope` unchanged |
| No crash | `logcat -b crash` has no entry for the package (cleared at the start of each run) |
| Always-on state | the latest `[LockdownAlwaysOn] Mode changed` line in `dumpsys vpn_management` |

Probe host: `example.com` was tried first and dropped: its server sometimes does not answer a bare
HTTP/1.0 request even when the network is fine, which produced false failures.

## Tests

### N: network switching (`scripts/vpn-resilience.sh net`)

| ID | Steps (adb) | Pass if |
|---|---|---|
| N0 | `svc wifi enable; svc data enable`; start capture in the app | probe goes through the tunnel |
| N1 | `svc wifi disable` (default network moves to mobile data) | within 30 s: probe through the tunnel, VPN up, same process |
| N2 | `svc wifi enable` (back to Wi-Fi) | same as N1 |
| N3 | `cmd connectivity airplane-mode enable`, 20 s, `... disable` | while offline the probe never goes direct; within 60 s of airplane off: probe through the tunnel, same process |
| N4 | 5 × (`svc wifi disable`, 3 s, `svc wifi enable`, 3 s) | within 30 s: probe through the tunnel, same process, no crash |

Not required to pass: a TCP connection that was open during a switch may break (its source address is
gone); apps reconnect.

### K: background kill (`scripts/vpn-resilience.sh kill`)

Run twice: with always-on off, and with always-on on (Settings, see R).

| ID | Steps (adb) | Pass if |
|---|---|---|
| K1 | `input keyevent HOME`, 5 s, `am kill app.privacyscope` | process not killed, capture still tunnelling |
| K2 | `am send-trim-memory app.privacyscope RUNNING_CRITICAL` | same as K1 |
| K3 | open 3 HTTPS sites, then `run-as app.privacyscope kill -9 <pid>` (process death, as the low-memory killer does) | both modes: capture back in a new process and tunnelling within 60 s, without user action (sticky restart; consent still valid) |
| K3-notify | after K3 | a "Capture was interrupted" notification is posted |
| K3-ui | after K3, open the Capture tab | shows "Stop capture" |
| K3-data | count stored handshakes and events before and after K3 (`run-as ... cat databases/privacyscope.db`, counts only) | every handshake stored before the kill is still stored; events show `UNEXPECTED_END` then `START:restart` |
| K4 | `am force-stop app.privacyscope` (user action) | always-on off: VPN removed, device online, not restarted (force-stop cancels restarts). always-on on: recorded only (INFO) |
| K4-ui | after K4, open the app | the Capture tab says "Capture stopped unexpectedly at HH:MM" |
| K-crash | | no crash entry for the package during the run |

`run-as` needs the debug build. On a release build use `adb shell am crash app.privacyscope` (Android 11+)
or let the system kill it under memory pressure.

### R: reboot with always-on VPN

Switch always-on on in **Settings → Network & internet → VPN → PrivacyScope (gear) → Always-on VPN**
(for R2 also **Block connections without VPN**). Writing `always_on_vpn_app` with `settings put` does
not work: the system resets it at boot (seen on API 36).

| ID | Steps | Pass if |
|---|---|---|
| R1 | `scripts/vpn-resilience.sh reboot-alwayson` (checks the mode, `adb reboot`, waits for `sys.boot_completed`, probes every 2 s) | probe through the tunnel within 60 s of `boot_completed`, with no user action. Probes that go direct before then are reported but allowed (no lockdown). |
| R2 | `scripts/vpn-resilience.sh reboot-lockdown` | as R1, and **no** probe goes direct before the tunnel is up |
| R2-kill | with lockdown on: `scripts/vpn-resilience.sh kill-lockdown` (`kill -9`, then probe every 2 s for 60 s) | capture back and tunnelling within 60 s; no probe goes out directly |

Switch always-on off again in the same Settings screen afterwards.

### B: 3-hour battery test (real phone only)

Emulator figures are meaningless. Two runs on the same phone, same day, same workload:
**A** capture off (baseline), **B** capture on.

Preparation:
1. Charge to 100 %. Same brightness, same apps open, no other VPN, Wi-Fi on the same network.
2. Pair wireless debugging so the phone can be unplugged:
   `adb pair <ip>:<pair-port>` then `adb connect <ip>:<port>` (Settings → Developer options → Wireless debugging).
3. Unplug the cable. `adb shell dumpsys battery` must show no AC/USB/wireless power.

Each run:
```
SERIAL=<ip:port> scripts/vpn-resilience.sh battery-start      # resets batterystats, prints level
SERIAL=<ip:port> scripts/vpn-resilience.sh battery-workload   # 3 h: every 15 min wake, open 3 sites, sleep
SERIAL=<ip:port> scripts/vpn-resilience.sh battery-end        # level, app power estimate, CPU, wakelocks
adb -s <ip:port> bugreport battery-<run>.zip                  # optional: open in Battery Historian
```

Pass if (**thresholds are proposals, to be confirmed**):

| Criterion | Proposed limit |
|---|---|
| Extra drain, run B minus run A | ≤ 3 percentage points over 3 h |
| PrivacyScope's share of estimated power use (run B) | ≤ 5 % |
| PrivacyScope CPU time (run B) | ≤ 10 min over 3 h |
| Partial wakelocks held by PrivacyScope | none longer than 1 min in total |
| Capture up for the whole run (workload log shows `vpn=up` every burst) | required |
| Crashes | none |

## Results 29/12/2026: emulator (Android 16, API 36, debug build)

| ID | Result | Detail |
|---|---|---|
| N0 | PASS | |
| N1 | PASS | tunnelling again after 1 s on mobile data, same process (default network confirmed MOBILE) |
| N2 | PASS | 1 s |
| N3 | PASS | offline while in airplane mode, never direct; tunnelling 3 s after airplane off |
| N4 | PASS | 1 s after the flaps, no crash |
| K1 | PASS | (both with and without always-on) |
| K2 | PASS | (both) |
| K3, always-on off | PASS | VPN gone after 1 s, device online directly, not restarted; UI shows "Start capture" |
| K3, always-on on | **FAIL** | capture not restarted within 60 s, nor after a later network change; traffic went direct |
| K3-data | **FAIL** | flows from before the kill are lost: they are kept in memory only |
| K4 | PASS / INFO | removed, not restarted (also not with always-on) |
| K-crash | PASS | |
| R1 | PASS | tunnelling 11 s after `boot_completed`; 1 direct probe before that (allowed) |
| R2 | PASS | tunnelling 11 s after `boot_completed`; 0 direct probes |
| R2-kill | **FAIL** | after the kill the device stayed **offline** ("Permission denied") until the app was opened |
| B | NOT RUN | no physical phone attached |

Also observed: with the capture running in the background (started from the app or by always-on), the
process sits at oom adj 100 with a foreground-flagged system binding (`BFGS`), so the system does not
treat it as cached. Not a foreground *service* with a notification, but not easily killed either.

Emulator limits: both emulator networks use the same DNS server (10.0.2.3), so N1/N2 do not test a
DNS server change (the tunnel's DNS servers are fixed when it starts). Repeat N1/N2 on a phone moving
between real Wi-Fi and a carrier network.

### Cause of the failures and fix (fix applied 30/12/2026, results below)

`PrivacyVpnService.onStartCommand` returns `START_NOT_STICKY`, and Android does not restart an
always-on VPN service whose process died (it only starts it at boot and when the setting changes).
So after a low-memory kill or crash: without lockdown the device silently stops being captured; with
lockdown it is silently offline. Proposed: return `START_STICKY` and, on the restart (null intent),
start capture only if `VpnService.prepare()` returns null (consent still granted). K3-data needs
flows/handshakes persisted (the existing `handshake` table).

Applied 30/12/2026: `START_STICKY` with the consent check; handshakes saved to the `handshake` table
within about a second; capture events (`START`/`STOP`/`REVOKED`/`UNEXPECTED_END`/`RESTART_BLOCKED`/...)
with a 30 s heartbeat; a notification when capture was interrupted or could not restart; the app reports
an interruption it finds on opening; records deleted after export or after 30 days.

## Results 30/12/2026: emulator re-run after the fix (Android 16, API 36, debug build)

The first attempt was void: the emulator had lost DNS (its resolver was fixed at launch and the Mac's
network had changed). Re-run after a cold boot.

| ID | Result | Detail |
|---|---|---|
| K1, K2 | PASS | both with and without always-on |
| K3, always-on off | PASS (1 run) / **FAIL** (4 of 4 in the repeat loop) | see "Sticky restart race" |
| K3, always-on on | **FAIL** (2 of 2) | not restarted |
| K3-notify | PASS when restarted | "Capture was interrupted" posted on the restart. No restart, no notification: a dead process cannot post one |
| K3-ui | PASS when restarted | |
| K3-data | PASS | 81 and then 142 handshakes stored before the kill, all kept; events show `UNEXPECTED_END:process_died` then `START:restart` |
| K4 | PASS / INFO | removed, not restarted |
| K4-ui | PASS | the Capture tab says "Capture stopped unexpectedly at HH:MM" on opening |
| K-crash | PASS | |
| R2-kill | PASS (1 run) / **FAIL** (3 of 4 in the repeat loop, the 4th unclear) | the passing run: back in 22 s, no direct traffic. Failed runs: offline (lockdown holds, no leak) until capture was started again |

### Sticky restart race

`START_STICKY` works only when ActivityManager handles the process death before the system's VPN
code unbinds from the service. When the TUN interface disappears, `Vpn.interfaceRemoved` calls
`unbindService`; if that reaches the dead process first, the log shows `Exception when unbinding
service app.privacyscope/.capture.PrivacyVpnService ... DeadObjectException`, and no `Scheduling
restart of crashed service` follows. The ServiceRecord stays with `startRequested=true
stopIfKilled=false app=null` and is never brought back. Tally of the SIGKILLs: 2 restarted by Android
(no exception in either), 9 not restarted (8 of them with the exception), 1 unclear (back after 62 s
with no restart scheduled, probably started by the test loop's recovery step). With and without always-on alike.
This is a system-side race that the app cannot fix with the start mode, and the low-memory killer kills the
same way. Persisted data and the gap record are not affected: the next start, or opening the app,
records `UNEXPECTED_END`.
