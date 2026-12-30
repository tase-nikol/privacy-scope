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
| K0-notify | after Start | the ongoing, silent "PrivacyScope is checking your apps" notification is shown (foreground service, type `systemExempted`) |
| K0-job | after Start | the 15-minute watchdog job (`CaptureWatchdogJob`, id 4201) is scheduled |
| K1 | `input keyevent HOME`, 5 s, `am kill app.privacyscope` | process not killed, capture still tunnelling |
| K2 | `am send-trim-memory app.privacyscope RUNNING_CRITICAL` | same as K1 |
| K3 | open 3 HTTPS sites, then `run-as app.privacyscope kill -9 <pid>` (process death, as the low-memory killer does) | both modes: capture back in a new process and tunnelling without user action (consent still valid). The script gives the sticky restart 60 s; if Android dropped it (see "Sticky restart race") it runs the watchdog job (`cmd jobscheduler run -f app.privacyscope 4201`), which must restart capture within 30 s. The result says which path worked |
| K3-ongoing | after K3 | the ongoing notification is back |
| K3-notify | after K3 | a "Capture was interrupted" notification is posted |
| K3-ui | after K3, open Home | shows "Stop checking" |
| K3-data | count stored handshakes and events before and after K3 (`run-as ... cat databases/privacyscope.db`, counts only) | every handshake stored before the kill is still stored; events show `UNEXPECTED_END` then `START:restart` (sticky) or `START:watchdog` |
| K4 | `am force-stop app.privacyscope` (user action) | always-on off: VPN removed, device online, not restarted (force-stop cancels restarts). always-on on: recorded only (INFO) |
| K4-ui | after K4, open the app | Home shows "Start checking" and **no** "stopped unexpectedly" message: a force-stop is the user's own stop, recorded as `STOP:force_stop` at the exit time (Android 11+ exit reasons) |
| K4-job | always-on off: after K4-ui, run the watchdog job | capture stays stopped and the job is cancelled: the watchdog never undoes a force-stop |
| K5 | `scripts/vpn-resilience.sh kill-natural`: `kill -9`, then wait without forcing the job | capture back within 35 min (15-minute period plus JobScheduler's flex) |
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
| R2-kill | with lockdown on: `scripts/vpn-resilience.sh kill-lockdown` (`kill -9`, probe every 2 s; at 60 s the watchdog job is run) | capture back and tunnelling within 90 s, via sticky restart or the job; no probe goes out directly. Without forcing, the device stays offline until the job runs (up to about 30 min): lockdown holds, so nothing leaks |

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

## Watchdog and ongoing notification (applied 30/12/2026)

- **Ongoing notification** while capture runs: "PrivacyScope is checking your apps", low importance
  (silent, no pop-up), with a Stop action. The service is a foreground service of type
  `systemExempted` (confirmed in `dumpsys activity services`: `isForeground=true types=0x00000400`).
- **15-minute watchdog** (`CaptureWatchdogJob`, JobScheduler id 4201, periodic, persisted across
  reboots). Restarts capture if it should be running (a "wanted" flag: set on start; cleared by the
  user's Stop, by another VPN taking over, or when consent is gone), is not running, and
  `VpnService.prepare()` returns null. Without consent it stands down, records `RESTART_BLOCKED` and
  tells the user: it never takes the VPN back from another app.
- **Force-stop** is the user's stop: Android 11+ exit reasons (`REASON_USER_REQUESTED`) tell the
  watchdog and the app to stand down; recorded as `STOP:force_stop` at the exit time, with no
  "stopped unexpectedly" message.
- **App update** (`MY_PACKAGE_REPLACED`): restarts at once if capture was on (`START:after_update`).
  An update is recorded by Android as `PACKAGE UPDATED`, not as a force-stop, so the two do not mix.
  Tested on an API 35 emulator: `adb install -r` over a running capture, VPN back 1 s later.

## Results 30/12/2026: watchdog re-run (Android 16, API 36, debug build)

Emulator DNS was stale for this run, so the probe used `PROBE_HOST=1.1.1.1` (an IP; no DNS
needed). K3-data counts include handshakes from earlier runs, since the browser traffic needs DNS:
the "all kept" check holds, but this run added few new handshakes.

| ID | Result | Detail |
|---|---|---|
| K0-notify, K0-job | PASS | notification shown, job scheduled |
| K1, K2 | PASS | always-on off and on |
| K3, always-on off | PASS (4 of 4 runs) | sticky restart failed every time (the race); the watchdog job restarted capture 1–2 s after it ran |
| K3, always-on on | PASS (1 of 1) | as above: via the watchdog in 2 s |
| K3-ongoing, K3-notify, K3-ui | PASS | |
| K3-data | PASS | stored handshakes all kept; events end `UNEXPECTED_END:process_died`, `START:watchdog` |
| K4 | PASS / INFO | removed, not restarted |
| K4-ui | PASS | "Start checking", no interruption message |
| K4-job | PASS (after a script fix) | job cancelled, capture stays stopped even when the job is run by hand. The first failure was the script matching the job's run history in `dumpsys`, not a scheduled job |
| K-crash | PASS | |
| R2-kill | PASS (4 of 4) | no sticky restart in any run; capture back 62–64 s after the kill via the job (run by the script at 60 s); no direct traffic (lockdown held) |
| K5 | PASS (1 run) | job not forced: capture back **1,132 s (19 min)** after the kill, `START:watchdog` |

What this means: after a process death that Android does not restart, capture now comes back by
itself, typically within 15–30 minutes (JobScheduler's period plus flex; longer in Doze). Under
lockdown the device is offline for that time (no leak). The sticky restart itself remains unreliable
(0 of 10 kills in this run, K5 included). Coverage gaps stay visible in the export as `UNEXPECTED_END` … `START:watchdog`.

