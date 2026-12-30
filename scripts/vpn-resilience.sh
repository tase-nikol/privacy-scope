#!/usr/bin/env bash
# VPN resilience tests for PrivacyScope. See docs/test-plan-vpn-resilience.md for the plan and criteria.
#
# Usage: scripts/vpn-resilience.sh <command>
#   status            one-line state (pid, VPN, tun0 bytes, default network)
#   net               N1-N4 network switching (emulator or phone with Wi-Fi + mobile data)
#   kill              K1-K4 background kill / process death / force-stop (debug build: needs run-as)
#   reboot-alwayson   R1 reboot with always-on VPN (no lockdown); switch always-on on in Settings first
#   reboot-lockdown   R2 reboot with always-on + "Block connections without VPN" switched on in Settings
#   kill-lockdown     R2-kill: SIGKILL the capture under always-on + lockdown
#   kill-natural      K5: SIGKILL, then wait up to 35 min for the restart without forcing the watchdog job
#   alwayson-off      how to switch always-on off again
#   battery-start     B1: reset batterystats and record the starting level (real phone, unplugged)
#   battery-end       B1: collect level, app power estimate, CPU time and wakelocks
#   battery-workload  B1: the 3-hour workload (one burst of traffic every 15 min)
#
# Env: ADB (default: adb on PATH), SERIAL (adb -s), PROBE_HOST (default one.one.one.one: answers plain HTTP reliably;
#      1.1.1.1 works without DNS).
# The probe is an HTTP HEAD from the device shell (uid 2000), which the VPN routes like any app.
set -u
ADB=${ADB:-adb}
[ -n "${SERIAL:-}" ] && ADB="$ADB -s $SERIAL"
PKG=app.privacyscope
PROBE_HOST=${PROBE_HOST:-one.one.one.one}
FAILS=0
RESULTS=()

sh_() { $ADB shell "$@" 2>/dev/null | tr -d '\r'; }
now() { date +%s; }
log() { printf '%s  %s\n' "$(date +%H:%M:%S)" "$*"; }
result() { # id verdict detail
    RESULTS+=("$1 $2 $3")
    [ "$2" = FAIL ] && FAILS=$((FAILS + 1))
    log "RESULT $1: $2 - $3"
}
summary() {
    echo; echo "== Summary"; printf '%s\n' "${RESULTS[@]}"
    echo "failures: $FAILS"
}

app_pid() { sh_ pidof $PKG; }
vpn_up() { sh_ dumpsys connectivity | grep -q "VPN CONNECTED extra: VPN:$PKG"; }
tun_bytes() { sh_ cat /proc/net/dev | awk -F'[: ]+' '/tun0:/ {print $3 + $11}'; }
default_net() { sh_ dumpsys connectivity | grep -m1 -oE 'Active default network: [0-9]+' | awk '{print $4}'; }
crash_count() { sh_ logcat -b crash -d | grep -c "$PKG"; }

# One HTTP HEAD request. Prints "tunnel", "direct" or "fail".
probe() {
    local before after ok
    before=$(tun_bytes); before=${before:-0}
    ok=$(sh_ "printf 'HEAD / HTTP/1.0\r\nHost: $PROBE_HOST\r\n\r\n' | nc -w 5 $PROBE_HOST 80 | head -1" | grep -c '^HTTP/')
    after=$(tun_bytes); after=${after:-0}
    if [ "$ok" -eq 0 ]; then echo fail
    elif [ "$after" -gt "$before" ]; then echo tunnel
    else echo direct
    fi
}

# wait_until <seconds> <command...>: polls once a second; prints the seconds it took, or "timeout".
wait_until() {
    local limit=$1; shift
    local t0; t0=$(now)
    while [ $(( $(now) - t0 )) -le "$limit" ]; do
        if "$@"; then echo $(( $(now) - t0 )); return 0; fi
        sleep 1
    done
    echo timeout; return 1
}
probe_is_tunnel() { [ "$(probe)" = tunnel ]; }
dns_ok() { sh_ ping -c1 -W3 one.one.one.one | grep -q '1 received'; }

WATCHDOG_JOB=4201 # CaptureWatchdogJob.JOB_ID
job_gone() { ! watchdog_scheduled; }
running_notification() { sh_ dumpsys notification --noredact | grep -q 'PrivacyScope is checking your apps'; }
# Only the registered-jobs line ("JOB #u0a213/4201: ..."); the run history also names the job.
watchdog_scheduled() { sh_ dumpsys jobscheduler $PKG | grep -qE "^ *JOB #u[0-9]+a[0-9]+/$WATCHDOG_JOB:"; }
# After a kill: give the sticky restart 60 s; if Android dropped it (the race in the test plan),
# run the 15-minute watchdog job now instead of waiting for it. Prints "sticky <s>", "watchdog <s>"
# or "none". $1 = the killed pid.
wait_restart() {
    local pid=$1 t
    back() { probe_is_tunnel && [ -n "$(app_pid)" ] && [ "$(app_pid)" != "$pid" ]; }
    if t=$(wait_until 60 back); then echo "sticky $t"; return 0; fi
    sh_ cmd jobscheduler run -f $PKG $WATCHDOG_JOB >/dev/null
    if t=$(wait_until 30 back); then echo "watchdog $t"; return 0; fi
    echo none; return 1
}
vpn_down() { ! vpn_up; }

# Finds a UI element by its exact text and taps its centre (last match wins: tabs are at the bottom).
tap_text() {
    sh_ uiautomator dump /sdcard/ps-ui.xml >/dev/null
    local b
    b=$(sh_ cat /sdcard/ps-ui.xml | tr '>' '\n' | grep "text=\"$1\"" | tail -1 |
        sed -E 's/.*bounds="\[([0-9]+),([0-9]+)\]\[([0-9]+),([0-9]+)\]".*/\1 \2 \3 \4/')
    [ -z "$b" ] && return 1
    set -- $b
    $ADB shell input tap $(( ($1 + $3) / 2 )) $(( ($2 + $4) / 2 ))
}
# uiautomator dump sometimes fails on a screen that keeps updating: try three times.
screen_has() {
    local _
    for _ in 1 2 3; do
        sh_ uiautomator dump /sdcard/ps-ui.xml >/dev/null
        sh_ cat /sdcard/ps-ui.xml | grep -q "text=\"$1\"" && return 0
        sleep 2
    done
    return 1
}
# Opens the Home tab (skipping the one-time introduction if it shows), where checking is started and stopped.
open_capture_tab() {
    sh_ am start -W -n $PKG/.MainActivity >/dev/null; sleep 1
    tap_text "Skip" && sleep 1 # only shown before the introduction was finished
    tap_text Home; sleep 1
}
start_capture() {
    vpn_up && return 0
    open_capture_tab
    tap_text "Start checking" || { log "no Start checking button"; return 1; }
    wait_until 15 vpn_up >/dev/null
}
stop_capture() { vpn_up || return 0; open_capture_tab; tap_text "Stop checking"; wait_until 10 vpn_down >/dev/null; }

# Opens three HTTPS sites in the browser, so the capture sees TLS/QUIC handshakes.
tls_traffic() {
    for u in https://www.wikipedia.org https://www.cloudflare.com https://www.google.com; do
        sh_ am start -a android.intent.action.VIEW -d "$u" >/dev/null; sleep 8
    done
    sh_ input keyevent HOME; sleep 3
}

# Prints "<handshakes> <TYPE:detail ...>" from the app's database (debug build: run-as).
# Only counts and event types leave the device copy; the copy is deleted at once.
db_counts() {
    local d; d=$(mktemp -d)
    $ADB exec-out run-as $PKG cat databases/privacyscope.db > "$d/p.db" 2>/dev/null
    $ADB exec-out run-as $PKG cat databases/privacyscope.db-wal > "$d/p.db-wal" 2>/dev/null
    printf '%s %s\n' "$(sqlite3 "$d/p.db" 'select count(*) from handshake' 2>/dev/null)" \
        "$(sqlite3 "$d/p.db" "select group_concat(type || ':' || detail, ' ') from (select type, detail from capture_event order by timestampMs, id)" 2>/dev/null)"
    rm -rf "$d"
}

status() {
    echo "pid=$(app_pid) vpn=$(vpn_up && echo up || echo down) tun0_bytes=$(tun_bytes) default_net=$(default_net) crashes=$(crash_count)"
}

# ---------------------------------------------------------------- network switching
test_net() {
    sh_ logcat -b crash -c
    sh_ svc wifi enable; sh_ svc data enable; sleep 5
    start_capture || { result N0 FAIL "capture did not start"; summary; return; }
    local pid t; pid=$(app_pid)
    [ "$(probe)" = tunnel ] && result N0 PASS "baseline probe through tunnel" || result N0 FAIL "baseline probe not through tunnel"

    log "N1: Wi-Fi off (switch to mobile data)"
    sh_ svc wifi disable
    t=$(wait_until 30 probe_is_tunnel)
    if [ "$t" != timeout ] && vpn_up && [ "$(app_pid)" = "$pid" ]; then result N1 PASS "tunnel traffic after ${t}s, same process"
    else result N1 FAIL "probe=$(probe) vpn=$(vpn_up && echo up || echo down) pid=$(app_pid) (was $pid) after ${t}"; fi

    log "N2: Wi-Fi on (switch back)"
    sh_ svc wifi enable
    sleep 8 # let Wi-Fi associate and become default
    t=$(wait_until 30 probe_is_tunnel)
    if [ "$t" != timeout ] && vpn_up && [ "$(app_pid)" = "$pid" ]; then result N2 PASS "tunnel traffic after ${t}s, same process"
    else result N2 FAIL "probe=$(probe) vpn=$(vpn_up && echo up || echo down) pid=$(app_pid) after ${t}"; fi

    log "N3: airplane mode on 20 s, then off"
    sh_ cmd connectivity airplane-mode enable; sleep 20
    local during; during=$(probe)
    sh_ cmd connectivity airplane-mode disable
    t=$(wait_until 60 probe_is_tunnel)
    if [ "$during" != direct ] && [ "$t" != timeout ] && vpn_up && [ "$(app_pid)" = "$pid" ]; then
        result N3 PASS "offline probe=$during; tunnel traffic ${t}s after airplane off"
    else result N3 FAIL "offline probe=$during; after: probe=$(probe) vpn=$(vpn_up && echo up || echo down) pid=$(app_pid) t=${t}"; fi

    log "N4: 5 quick Wi-Fi flaps (3 s apart)"
    for _ in 1 2 3 4 5; do sh_ svc wifi disable; sleep 3; sh_ svc wifi enable; sleep 3; done
    sleep 8
    t=$(wait_until 30 probe_is_tunnel)
    local crashes; crashes=$(crash_count)
    if [ "$t" != timeout ] && vpn_up && [ "$(app_pid)" = "$pid" ] && [ "$crashes" -eq 0 ]; then result N4 PASS "tunnel traffic after ${t}s, no crash"
    else result N4 FAIL "probe=$(probe) vpn=$(vpn_up && echo up || echo down) pid=$(app_pid) crashes=$crashes t=${t}"; fi
    summary
}

# ---------------------------------------------------------------- background kill
test_kill() {
    sh_ logcat -b crash -c
    local always; always=$(sh_ settings get secure always_on_vpn_app)
    log "always-on VPN app: $always"
    dns_ok || log "WARNING: device DNS is dead: tls_traffic cannot run, so K3-data is void (cold-boot the emulator)"
    start_capture || { result K0 FAIL "capture did not start"; summary; return; }
    local pid t; pid=$(app_pid)
    if running_notification; then result K0-notify PASS "ongoing 'PrivacyScope is checking your apps' notification shown"
    else result K0-notify FAIL "no ongoing notification while capture runs"; fi
    if watchdog_scheduled; then result K0-job PASS "15-minute watchdog job scheduled"
    else result K0-job FAIL "watchdog job $WATCHDOG_JOB not scheduled"; fi

    log "K1: app in background, then am kill (what the system does to cached apps)"
    sh_ input keyevent HOME; sleep 5
    sh_ am kill $PKG; sleep 5
    if [ "$(app_pid)" = "$pid" ] && vpn_up && [ "$(probe)" = tunnel ]; then result K1 PASS "process kept alive, capture still running"
    else result K1 FAIL "pid=$(app_pid) (was $pid) vpn=$(vpn_up && echo up || echo down) probe=$(probe)"; fi

    log "K2: severe memory pressure signal"
    sh_ am send-trim-memory $PKG RUNNING_CRITICAL; sleep 5
    if [ "$(app_pid)" = "$pid" ] && vpn_up && [ "$(probe)" = tunnel ]; then result K2 PASS "still running after RUNNING_CRITICAL"
    else result K2 FAIL "pid=$(app_pid) vpn=$(vpn_up && echo up || echo down) probe=$(probe)"; fi

    log "K3: process death (SIGKILL, as the low-memory killer would)"
    tls_traffic # so there are handshakes to lose
    local before; before=$(db_counts)
    log "stored before the kill: $before"
    sh_ run-as $PKG kill -9 "$pid"
    local t_down; t_down=$(wait_until 15 vpn_down)
    # START_STICKY restarts the service if Android keeps its record; otherwise the watchdog job does.
    local how; how=$(wait_restart "$pid")
    local newpid; newpid=$(app_pid)
    if [ "$how" != none ]; then
        result K3 PASS "VPN back and tunnelling, new process $newpid, via ${how% *} after ${how#* }s (down after ${t_down}s; always-on: $always)"
    else result K3 FAIL "not restarted by sticky (60 s) or the watchdog job (30 s) (vpn=$(vpn_up && echo up || echo down) probe=$(probe) pid=$newpid)"; fi
    if running_notification; then result K3-ongoing PASS "ongoing notification back after the restart"
    else result K3-ongoing FAIL "no ongoing notification after the restart"; fi
    if sh_ dumpsys notification --noredact | grep -A3 "pkg=$PKG" | grep -q .; then
        sh_ dumpsys notification --noredact | grep -q "Capture was interrupted" &&
            result K3-notify PASS "'Capture was interrupted' notification posted" ||
            result K3-notify FAIL "a notification is posted but not the interruption one"
    else result K3-notify FAIL "no notification from $PKG"; fi
    open_capture_tab
    if screen_has "Stop checking"; then result K3-ui PASS "Home shows checking is on"
    else result K3-ui FAIL "Home does not show Stop checking after the restart"; fi

    # Handshakes are saved within a second of being seen, and the gap is in the event log.
    local after_kill; after_kill=$(db_counts)
    log "stored after the restart: $after_kill"
    local hs_before hs_after; hs_before=${before%% *}; hs_after=${after_kill%% *}
    if [ "${hs_before:-0}" -gt 0 ] && [ "${hs_after:-0}" -ge "$hs_before" ] &&
        echo "$after_kill" | grep -q "UNEXPECTED_END" && echo "$after_kill" | grep -qE "START:(restart|watchdog|always_on)"; then
        result K3-data PASS "$hs_before handshakes stored before the kill all kept; events: ${after_kill#* }"
    else result K3-data FAIL "before: $before / after: $after_kill"; fi

    log "K4: force-stop (user action)"
    start_capture; pid=$(app_pid)
    sh_ am force-stop $PKG
    t=$(wait_until 15 vpn_down)
    sleep 10
    if [ "$always" = "$PKG" ]; then
        if vpn_up; then result K4 INFO "always-on: VPN restarted after force-stop"; else result K4 INFO "always-on: VPN not restarted after force-stop (probe=$(probe))"; fi
    elif [ "$t" != timeout ] && [ "$(probe)" = direct ]; then result K4 PASS "VPN removed after ${t}s, device online, not restarted (force-stop cancels sticky restarts)"
    else result K4 FAIL "vpn=$(vpn_up && echo up || echo down) probe=$(probe)"; fi
    if ! vpn_up; then # force-stop is the user's own stop: no "stopped unexpectedly" message
        open_capture_tab
        if screen_has "Start checking" && ! sh_ cat /sdcard/ps-ui.xml | grep -q 'stopped unexpectedly at'; then
            result K4-ui PASS "app shows capture stopped, no interruption message"
        else result K4-ui FAIL "expected Start checking and no 'stopped unexpectedly' message"; fi
    fi
    if [ "$always" != "$PKG" ]; then # the watchdog must not undo a force-stop, even once the app is open again
        sleep 2
        sh_ cmd jobscheduler run -f $PKG $WATCHDOG_JOB >/dev/null; sleep 10
        if vpn_up; then result K4-job FAIL "the watchdog job restarted capture after a force-stop"
        elif ! wait_until 20 job_gone >/dev/null; then result K4-job FAIL "capture stayed stopped but the job is still scheduled"
        else result K4-job PASS "watchdog stood down after the force-stop (capture stopped, job cancelled)"; fi
        log "events: $(db_counts | grep -oE '(STOP|UNEXPECTED_END):[a-z_]*' | tail -2 | tr '\n' ' ')"
    fi
    local crashes; crashes=$(crash_count)
    [ "$crashes" -eq 0 ] && result K-crash PASS "no crash entries" || result K-crash FAIL "$crashes crash entries for $PKG"
    summary
}

# ---------------------------------------------------------------- reboot with always-on
boot_wait() {
    sleep 10 # let the old system go down, so the checks below do not see the previous boot
    $ADB wait-for-device
    local t0; t0=$(now)
    until [ "$(sh_ getprop sys.boot_completed)" = 1 ]; do
        sleep 1
        if [ $(( $(now) - t0 )) -gt 300 ]; then return 1; fi
    done
    return 0
}
# Always-on must be switched on in Settings > Network & internet > VPN > PrivacyScope (gear).
# Writing the secure settings directly does not work: the system resets them at boot (tested on API 36).
alwayson_state() { # prints "alwaysOn=<bool> lockdown=<bool>" from the system's latest mode change
    sh_ dumpsys vpn_management | grep -m1 -oE 'lockdown=(true|false) alwaysOn=(true|false)' |
        awk '{print $2" "$1}'
}
test_reboot() { # $1 = 0 (always-on) or 1 (lockdown)
    local lockdown=$1 id want; id=$([ "$lockdown" = 1 ] && echo R2 || echo R1)
    want="alwaysOn=true lockdown=$([ "$lockdown" = 1 ] && echo true || echo false)"
    if [ "$(alwayson_state)" != "$want" ] || [ "$(sh_ settings get secure always_on_vpn_app)" != "$PKG" ]; then
        result $id SETUP "need $want for $PKG, found '$(alwayson_state)' for '$(sh_ settings get secure always_on_vpn_app)'. Set it in Settings > VPN > PrivacyScope"
        summary; return
    fi
    log "$id: $want; rebooting"
    $ADB reboot
    boot_wait || { result $id FAIL "device did not finish booting"; summary; return; }
    log "boot completed; probing until the VPN is up"
    local t0 leaks=0 t=timeout p; t0=$(now)
    while [ $(( $(now) - t0 )) -le 120 ]; do
        p=$(probe)
        [ "$p" = direct ] && leaks=$((leaks + 1))
        if [ "$p" = tunnel ]; then t=$(( $(now) - t0 )); break; fi
        sleep 2
    done
    local still; still=$(alwayson_state)
    if [ "$t" = timeout ]; then result $id FAIL "no tunnelled traffic within 120 s of boot_completed (vpn=$(vpn_up && echo up || echo down), pid=$(app_pid), system: $still)"
    elif [ "$lockdown" = 1 ] && [ "$leaks" -gt 0 ]; then result $id FAIL "tunnel up after ${t}s but $leaks probes went out directly before it (leak under lockdown)"
    else result $id PASS "tunnel up and capturing ${t}s after boot_completed without user action; direct probes before it: $leaks; system: $still"; fi
    summary
}
# R2-kill: under lockdown, kill the capture process. Lockdown must keep blocking (no direct
# traffic) and the sticky restart must bring capture back, so the device is not left offline.
test_kill_lockdown() {
    sh_ logcat -b crash -c
    if [ "$(alwayson_state)" != "alwaysOn=true lockdown=true" ]; then
        result R2-kill SETUP "need always-on + lockdown, found '$(alwayson_state)'"; summary; return
    fi
    start_capture || { result R2-kill FAIL "capture not running"; summary; return; }
    local pid; pid=$(app_pid)
    sh_ run-as $PKG kill -9 "$pid"
    # Probe every 2 s: 60 s for the sticky restart, then run the watchdog job and give it 30 s.
    local t0 leaks=0 t=timeout p how=none forced=0; t0=$(now)
    while [ $(( $(now) - t0 )) -le 90 ]; do
        p=$(probe)
        [ "$p" = direct ] && leaks=$((leaks + 1))
        if [ "$p" = tunnel ] && [ -n "$(app_pid)" ] && [ "$(app_pid)" != "$pid" ]; then
            t=$(( $(now) - t0 )); how=$([ $forced = 1 ] && echo watchdog || echo sticky); break
        fi
        if [ $forced = 0 ] && [ $(( $(now) - t0 )) -ge 60 ]; then
            log "no sticky restart after 60 s: running the watchdog job"
            sh_ cmd jobscheduler run -f $PKG $WATCHDOG_JOB >/dev/null; forced=1
        fi
        sleep 2
    done
    if [ "$t" = timeout ]; then result R2-kill FAIL "device not back online through the tunnel within 90 s (vpn=$(vpn_up && echo up || echo down), pid=$(app_pid))"
    elif [ "$leaks" -gt 0 ]; then result R2-kill FAIL "back after ${t}s via $how but $leaks probes went out directly"
    else result R2-kill PASS "capture back and tunnelling ${t}s after the kill via $how, no direct traffic in between"; fi
    summary
}
# K5: does the watchdog fire by itself? Kill, then wait without forcing the job. JobScheduler runs a
# 15-minute periodic job somewhere in its period (flex), later if the device is dozing.
test_kill_natural() {
    start_capture || { result K5 FAIL "capture not running"; summary; return; }
    local pid t; pid=$(app_pid)
    sh_ run-as $PKG kill -9 "$pid"
    back() { probe_is_tunnel && [ -n "$(app_pid)" ] && [ "$(app_pid)" != "$pid" ]; }
    if t=$(wait_until 2100 back); then
        result K5 PASS "capture back ${t}s after the kill without forcing the job; last start: $(db_counts | grep -oE 'START:[a-z_]+' | tail -1)"
    else result K5 FAIL "not back within 35 min (vpn=$(vpn_up && echo up || echo down), pid=$(app_pid))"; fi
    summary
}
alwayson_off() {
    log "Switch always-on off in Settings > Network & internet > VPN > PrivacyScope (gear). Current: $(alwayson_state)"
}

# ---------------------------------------------------------------- battery (real phone)
battery_start() {
    [ "$(sh_ getprop ro.kernel.qemu)" = 1 ] && log "WARNING: this is an emulator; battery figures are meaningless"
    sh_ dumpsys batterystats --reset >/dev/null
    log "batterystats reset. $(sh_ dumpsys battery | grep -E 'level|AC powered|USB powered|Wireless powered' | tr -s ' ' | tr '\n' ' ')"
    log "Unplug the phone now (use wireless debugging). Capture: $(vpn_up && echo ON || echo OFF)"
}
battery_end() {
    local uid; uid=$(sh_ dumpsys package $PKG | grep -m1 -oE 'userId=[0-9]+' | cut -d= -f2)
    echo "== level"; sh_ dumpsys battery | grep -E ' level|temperature'
    echo "== PrivacyScope (uid $uid) power estimate, CPU, wakelocks"
    sh_ dumpsys batterystats --charged $PKG | grep -E "Estimated power use|Uid u0a$((uid - 10000))|^ +u0a$((uid - 10000))|Wake lock|Cpu|Total cpu time|Mobile network|Wi-Fi network" | head -40
    echo "== VPN still up: $(vpn_up && echo yes || echo NO)   crashes: $(crash_count)"
    echo "Save a full report for Battery Historian with: $ADB bugreport battery-$(date +%Y%m%d-%H%M).zip"
}
battery_workload() { # 3 h: a burst of traffic every 15 minutes, screen otherwise off
    local end=$(( $(now) + 3 * 3600 ))
    while [ "$(now)" -lt "$end" ]; do
        sh_ input keyevent WAKEUP
        for u in https://www.wikipedia.org https://www.bbc.com https://www.google.com; do
            sh_ am start -a android.intent.action.VIEW -d "$u" >/dev/null; sleep 20
        done
        sh_ input keyevent SLEEP
        log "burst done; vpn=$(vpn_up && echo up || echo DOWN) level=$(sh_ dumpsys battery | awk '/ level/ {print $2}')"
        sleep 840
    done
}

case "${1:-}" in
    status) status ;;
    net) test_net ;;
    kill) test_kill ;;
    reboot-alwayson) test_reboot 0 ;;
    reboot-lockdown) test_reboot 1 ;;
    kill-lockdown) test_kill_lockdown ;;
    kill-natural) test_kill_natural ;;
    alwayson-off) alwayson_off ;;
    battery-start) battery_start ;;
    battery-end) battery_end ;;
    battery-workload) battery_workload ;;
    *) sed -n '2,20p' "$0"; exit 2 ;;
esac
[ "$FAILS" -eq 0 ]
