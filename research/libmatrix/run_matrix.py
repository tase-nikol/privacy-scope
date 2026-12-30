#!/usr/bin/env python3
"""Run every HTTP client in the libmatrix test apps on a set of Android emulators against the
local TLS mirror, and collect one CSV row per (image, client, variant).

  python3 run_matrix.py                      # all images in IMAGES, all clients, default variants
  python3 run_matrix.py --images api36 --clients okhttp,webview --variants default,optin
  python3 run_matrix.py --serial emulator-5554 --images api36   # use an already running device
  python3 run_matrix.py --serial <usb serial> --images phone --device-label "Android 17 phone" \
      --url https://127.0.0.1:8443/mirror --reverse --out results/phone   # a real phone over USB

For each image the script creates an AVD (libmatrix-<key>) if needed, boots it headless on its own
port, installs the apps, runs each client in a fresh process, then shuts the emulator down again.
The mirror server (server/tls_mirror) is started and stopped by the script. An emulator reaches it at
https://10.0.2.2:8443. A phone on USB reaches it through `adb reverse` (--reverse) at
https://127.0.0.1:8443, so the mirror still listens on the Mac's loopback only.

Output in --out (default results/): matrix.csv, mirror.jsonl (the server's log of every connection),
device-<key>.json (what each device reported), and heatmap.svg from heatmap.py.
"""
import argparse
import csv
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
SDK = Path(os.environ.get("ANDROID_HOME", Path.home() / "Library/Android/sdk"))
ADB = str(SDK / "platform-tools/adb")
EMULATOR = str(SDK / "emulator/emulator")

# key -> (system image, label). Android 18 is only published as a 16 KB page-size beta image.
IMAGES = {
    "api34": ("system-images;android-34;google_apis_playstore;arm64-v8a", "Android 14 (API 34)"),
    "api35": ("system-images;android-35;google_apis_playstore;arm64-v8a", "Android 15 (API 35)"),
    "api36": ("system-images;android-36;google_apis_playstore;arm64-v8a", "Android 16 (API 36)"),
    "api37": ("system-images;android-37.0;google_apis_playstore;arm64-v8a", "Android 17 (API 37)"),
    "api38b": ("system-images;android-38.0-beta2;google_apis_playstore_ps16k;arm64-v8a", "Android 18 beta 2 (API 38)"),
}

# client id -> (package, activity, label). Kotlin clients share one app.
KOTLIN_PKG = "app.privacyscope.libmatrix"
CLIENTS = {
    "httpurlconnection": (KOTLIN_PKG, ".RunActivity", "HttpsURLConnection"),
    "okhttp": (KOTLIN_PKG, ".RunActivity", "OkHttp"),
    "okhttp_conscrypt": (KOTLIN_PKG, ".RunActivity", "OkHttp + Conscrypt"),
    "cronet_gms": (KOTLIN_PKG, ".RunActivity", "Cronet (Play services)"),
    "cronet_bundled": (KOTLIN_PKG, ".RunActivity", "Cronet (bundled)"),
    "httpengine": (KOTLIN_PKG, ".RunActivity", "HttpEngine (platform)"),
    "webview": (KOTLIN_PKG, ".RunActivity", "WebView"),
    "ktor_cio": (KOTLIN_PKG, ".RunActivity", "Ktor CIO"),
    "flutter_dart_io": ("app.privacyscope.libmatrix.flutter", "app.privacyscope.libmatrix.libmatrix_flutter.MainActivity", "Flutter (dart:io HttpClient)"),
    "react_native_fetch": ("app.privacyscope.libmatrix.rn", ".MainActivity", "React Native (fetch)"),
}

APKS = {
    KOTLIN_PKG: HERE / "android/app/build/outputs/apk/debug/app-debug.apk",
    "app.privacyscope.libmatrix.flutter": HERE / "flutter_app/build/app/outputs/flutter-apk/app-release.apk",
    "app.privacyscope.libmatrix.rn": HERE / "rn_app/android/app/build/outputs/apk/release/app-release.apk",
}

# Server group lists (OpenSSL syntax). "A:B" is one tuple: the server picks from the client's key
# shares without a HelloRetryRequest. "A/B" prefers A and asks for it with a HelloRetryRequest.
SERVER_CONFIGS = {
    "default": "X25519MLKEM768:X25519",                       # as specified: hybrid and X25519 only
    "broad": "X25519MLKEM768:X25519:secp256r1:secp384r1",     # also P-256/P-384, like most public servers
    "hrr": "X25519MLKEM768/X25519:secp256r1:secp384r1",       # prefers ML-KEM even at the cost of a HelloRetryRequest
}

PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x6399, 0x0200, 0x0201, 0x0202}

COLUMNS = [
    "server_config", "server_groups", "rep", "image", "android", "sdk_int", "build_id", "security_patch", "client", "client_label", "variant",
    "library", "library_version", "conscrypt_module", "webview", "gms", "ok", "error", "tls_version",
    "offered_groups", "key_share_groups", "selected_group", "selected_group_name", "hello_retry",
    "offers_pq", "pq_key_share", "label", "alpn_offered", "conn_ids", "run",
]


def sh(*args, check=True, timeout=None, capture=True):
    r = subprocess.run(args, capture_output=capture, text=True, timeout=timeout)
    if check and r.returncode != 0:
        raise RuntimeError(f"{' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout if capture else ""


def adb(serial, *args, **kw):
    return sh(ADB, "-s", serial, *args, **kw)


def label(offered, selected, handshake_ok):
    """The PQ readiness rule from CLAUDE.md, applied to what the mirror saw."""
    if not handshake_ok or selected is None:
        return "UNKNOWN"
    if selected in PQ_GROUPS:
        return "PQ_PROTECTED"
    return "PQ_CAPABLE_NOT_USED" if any(g in PQ_GROUPS for g in offered) else "CLASSICAL_ONLY"


def hexes(values):
    """Hex group codes without GREASE."""
    out = []
    for v in values:
        i = int(v, 16)
        if (i & 0x0F0F) == 0x0A0A and (i >> 8) == (i & 0xFF):
            continue
        out.append(i)
    return out


# ------------------------------------------------------------------ mirror

class Mirror:
    def __init__(self, log_path, groups):
        self.log_path = log_path
        self.groups = groups
        self.proc = None

    def __enter__(self):
        binary = HERE / "server/tls_mirror"
        certs = HERE / "server/certs"
        if not binary.exists() or not (certs / "server.pem").exists():
            sh("make", "-C", str(HERE / "server"), "tls_mirror", "certs")
        self.proc = subprocess.Popen(
            [str(binary), "--cert", str(certs / "server.pem"), "--key", str(certs / "server.key"),
             "--groups", self.groups, "--log", str(self.log_path)],
            stderr=subprocess.PIPE, text=True)
        print(self.proc.stderr.readline().strip())
        return self

    def __exit__(self, *exc):
        self.proc.terminate()
        self.proc.wait(timeout=10)

    def offset(self):
        return self.log_path.stat().st_size if self.log_path.exists() else 0

    def records_since(self, offset):
        if not self.log_path.exists():
            return []
        with open(self.log_path) as f:
            f.seek(offset)
            return [json.loads(line) for line in f if line.strip()]


# ------------------------------------------------------------------ emulators

def ensure_avd(key, image):
    """Writes the AVD files directly (a plain phone profile), so no avdmanager is needed."""
    name = f"libmatrix-{key}"
    home = Path(os.environ.get("ANDROID_AVD_HOME", Path.home() / ".android/avd"))
    avd_dir = home / f"{name}.avd"
    _, platform, tag, abi = image.split(";")
    sysdir = f"system-images/{platform}/{tag}/{abi}/"
    if not (SDK / sysdir).exists():
        raise RuntimeError(f"system image not installed: {image} (sdkmanager --install '{image}')")
    if (home / f"{name}.ini").exists():
        return name
    print(f"creating AVD {name} from {image}")
    avd_dir.mkdir(parents=True, exist_ok=True)
    (home / f"{name}.ini").write_text(
        f"avd.ini.encoding=UTF-8\npath={avd_dir}\npath.rel=avd/{name}.avd\ntarget={platform}\n")
    config = {
        "AvdId": name, "avd.ini.displayname": name, "avd.ini.encoding": "UTF-8",
        "PlayStore.enabled": "true" if "playstore" in tag else "false",
        "abi.type": abi, "hw.cpu.arch": "arm64", "hw.cpu.ncore": "2", "hw.ramSize": "3072",
        "disk.dataPartition.size": "6442450944", "hw.lcd.density": "420", "hw.lcd.width": "1080",
        "hw.lcd.height": "2400", "hw.keyboard": "yes", "hw.gpu.enabled": "yes", "hw.gpu.mode": "auto",
        "hw.sdCard": "no", "image.sysdir.1": sysdir, "tag.id": tag, "tag.ids": tag, "target": platform,
        "fastboot.forceColdBoot": "yes", "vm.heapSize": "336",
    }
    (avd_dir / "config.ini").write_text("".join(f"{k} = {v}\n" for k, v in config.items()))
    return name


def boot(name, port, out):
    serial = f"emulator-{port}"
    log = open(Path(out) / f"emulator-{name}.log", "w")
    proc = subprocess.Popen(
        [EMULATOR, "-avd", name, "-port", str(port), "-no-window", "-no-audio", "-no-boot-anim",
         "-no-snapshot", "-gpu", "swiftshader_indirect", "-memory", "3072"],
        stdout=log, stderr=subprocess.STDOUT)
    t0 = time.time()
    while time.time() - t0 < 600:
        if proc.poll() is not None:
            raise RuntimeError(f"emulator {name} exited; see {out}/emulator-{name}.log")
        r = subprocess.run([ADB, "-s", serial, "shell", "getprop", "sys.boot_completed"], capture_output=True, text=True)
        if r.stdout.strip() == "1":
            time.sleep(20)  # let the package manager and Play services settle
            return serial, proc
        time.sleep(3)
    proc.terminate()
    raise RuntimeError(f"{name} did not boot in 10 min")


def shutdown(serial, proc):
    subprocess.run([ADB, "-s", serial, "emu", "kill"], capture_output=True)
    try:
        proc.wait(timeout=60)
    except subprocess.TimeoutExpired:
        proc.kill()


# ------------------------------------------------------------------ one client run

def run_client(serial, client, variant, run_id, timeout=90, url="https://10.0.2.2:8443/mirror"):
    pkg, activity, _ = CLIENTS[client]
    adb(serial, "shell", "am", "force-stop", pkg)
    adb(serial, "logcat", "-c", check=False)
    adb(serial, "shell", "am", "start", "-W", "-n", f"{pkg}/{activity}",
        "--es", "lib", client, "--es", "variant", variant, "--es", "run", run_id, "--es", "url", url, timeout=60)
    t0 = time.time()
    while time.time() - t0 < timeout:
        found = parse_result(adb(serial, "logcat", "-d", "-v", "raw", check=False), run_id)
        if found:
            return found
        time.sleep(1)
    return {"run": run_id, "lib": client, "variant": variant, "ok": False, "error": f"no result in {timeout} s",
            "library": "", "library_version": "", "device": {}, "mirror": None}


def parse_result(log, run_id):
    """Finds the result line for run_id: "LIBMATRIX {json}" (Kotlin) or numbered
    "LIBMATRIX-CHUNK <run> <i>/<n> <text>" lines (Flutter, React Native)."""
    chunks = {}
    for line in log.splitlines():
        k = line.find("LIBMATRIX-CHUNK ")
        if k >= 0:
            parts = line[k:].split(" ", 3)
            if len(parts) == 4 and parts[1] == run_id:
                i, n = parts[2].split("/")
                chunks[int(i)] = parts[3]
                if len(chunks) == int(n):
                    try:
                        return json.loads("".join(chunks[j] for j in sorted(chunks)))
                    except ValueError:
                        return None
            continue
        k = line.find("LIBMATRIX ")
        j = line.find("{", k) if k >= 0 else -1
        if j >= 0 or line.startswith("{"):
            try:
                d = json.loads(line[max(j, 0):])
            except ValueError:
                continue
            if d.get("run") == run_id:
                return d
    return None


def row_for(key, image_label, client, variant, result, records):
    dev = result.get("device") or {}
    # The connection(s) this run made: the request carries the run id; failed handshakes carry none,
    # so they are attributed by time window (runs are sequential).
    mine = [r for r in records if f"run={result['run']}" in r.get("request_line", "")]
    hs = mine or [r for r in records if not r.get("request_line")]
    hellos = [r for r in hs if r.get("client_hello_seen")]
    first = (hellos or hs or [result.get("mirror") or {}])[0]
    offered = hexes(first.get("offered_groups", []))
    shares = hexes(first.get("key_share_groups", []))
    sel = first.get("selected_group") or ""
    sel_i = int(sel, 16) if sel else None
    return {
        "image": key, "android": image_label, "sdk_int": dev.get("sdk_int", ""), "build_id": dev.get("build_id", ""),
        "security_patch": dev.get("security_patch", ""), "client": client, "client_label": CLIENTS[client][2],
        "variant": variant, "library": result.get("library", ""), "library_version": result.get("library_version", ""),
        "conscrypt_module": dev.get("conscrypt_module", ""), "webview": dev.get("webview", ""), "gms": dev.get("gms", ""),
        "ok": result.get("ok"), "error": (result.get("error") or first.get("handshake_error") or "")[:300],
        "tls_version": first.get("tls_version", ""),
        "offered_groups": ";".join(f"0x{g:04x}" for g in offered),
        "key_share_groups": ";".join(f"0x{g:04x}" for g in shares),
        "selected_group": sel, "selected_group_name": first.get("selected_group_name", ""),
        "hello_retry": first.get("hello_retry", ""),
        "offers_pq": any(g in PQ_GROUPS for g in offered) if hs or result.get("mirror") else "",
        "pq_key_share": any(g in PQ_GROUPS for g in shares) if hs or result.get("mirror") else "",
        "label": (label(offered, sel_i, first.get("handshake_ok", False)) if first.get("client_hello_seen")
                  else "NO_CLIENT_HELLO" if hs else "NO_CONNECTION"),
        "alpn_offered": first.get("alpn_offered", ""),
        "conn_ids": ";".join(str(r["conn_id"]) for r in hs), "run": result["run"],
    }


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--images", default=",".join(IMAGES))
    ap.add_argument("--clients", default=",".join(CLIENTS))
    ap.add_argument("--variants", default="default")
    ap.add_argument("--serial", help="use this running device instead of booting emulators (one image only)")
    ap.add_argument("--device-label", help="with --serial: label for a device that is not in IMAGES (e.g. a real phone)")
    ap.add_argument("--url", default="https://10.0.2.2:8443/mirror", help="mirror URL as the device sees it")
    ap.add_argument("--reverse", action="store_true", help="adb reverse tcp:8443 for the run (USB phone; removed afterwards)")
    ap.add_argument("--out", default=str(HERE / "results"))
    ap.add_argument("--configs", default="default", help=f"server group configs, from {list(SERVER_CONFIGS)}")
    ap.add_argument("--repeat", type=int, default=1, help="runs per cell for the first config")
    ap.add_argument("--extra-repeat", type=int, default=1, help="runs per cell for the other configs")
    ap.add_argument("--port", type=int, default=5570, help="first emulator console port")
    ap.add_argument("--append", action="store_true", help="append to an existing matrix.csv")
    ap.add_argument("--pcap", help="also capture the mirror's port on lo0 with tshark into this file (for validate_tshark.py)")
    args = ap.parse_args()

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    csv_path = out / "matrix.csv"
    rows = []
    if args.append and csv_path.exists():
        rows = list(csv.DictReader(open(csv_path)))
    keys = args.images.split(",")
    clients = args.clients.split(",")
    variants = args.variants.split(",")
    stamp = time.strftime("%Y%m%d%H%M%S")

    capture = None
    if args.pcap:  # only the mirror's port: no other loopback traffic is recorded
        capture = subprocess.Popen([shutil.which("tshark") or "/opt/homebrew/bin/tshark", "-i", "lo0", "-f", "tcp port 8443",
                                    "-w", args.pcap, "-q"], stderr=subprocess.DEVNULL)
        time.sleep(3)
    try:
        run_all(args, out, csv_path, rows, keys, clients, variants, stamp)
    finally:
        if capture:
            time.sleep(2)
            capture.terminate()
            capture.wait(timeout=30)
    print(f"wrote {csv_path} ({len(rows)} rows)")
    for config in args.configs.split(","):
        name = "heatmap.svg" if config == "default" else f"heatmap-{config}.svg"
        subprocess.run([sys.executable, str(HERE / "heatmap.py"), str(csv_path), str(out / name), config], check=False)


def run_all(args, out, csv_path, rows, keys, clients, variants, stamp):
    configs = args.configs.split(",")
    for n, key in enumerate(keys):
        image, image_label = IMAGES[key] if key in IMAGES else (None, args.device_label or key)
        started = None
        if args.serial:
            serial = args.serial
        elif image is None:
            raise RuntimeError(f"{key} is not in IMAGES: use --serial for a real device")
        else:
            name = ensure_avd(key, image)
            print(f"booting {name}")
            serial, started = boot(name, args.port + 2 * n, out)
        if args.reverse:
            adb(serial, "reverse", "tcp:8443", "tcp:8443")
        try:
            for pkg, apk in APKS.items():
                if any(CLIENTS[c][0] == pkg for c in clients):
                    if not apk.exists():
                        print(f"  missing {apk}; skipping its clients")
                        continue
                    adb(serial, "install", "-r", "-g", str(apk), timeout=300)
            device_seen = None
            for ci, config in enumerate(configs):
                reps = args.repeat if ci == 0 else args.extra_repeat
                with Mirror(out / "mirror.jsonl", SERVER_CONFIGS[config]) as mirror:
                    for rep in range(1, reps + 1):
                        for client in clients:
                            if not APKS[CLIENTS[client][0]].exists():
                                continue
                            for variant in variants:
                                run_id = f"{stamp}-{key}-{config}-{rep}-{client}-{variant}"
                                mark = mirror.offset()
                                result = run_client(serial, client, variant, run_id, url=args.url)
                                time.sleep(1)
                                row = row_for(key, image_label, client, variant, result, mirror.records_since(mark))
                                if "not available for this client" in str(row["error"]):
                                    continue  # no opt-in exists for this client
                                row.update(server_config=config, server_groups=SERVER_CONFIGS[config], rep=rep)
                                rows.append(row)
                                device_seen = device_seen or result.get("device")
                                print(f"  {key:7} {config:7} #{rep} {client:20} {variant:8} {row['label']:20} "
                                      f"offered={row['offered_groups'] or '-'} selected={row['selected_group_name'] or '-'}"
                                      f"{' HRR' if row['hello_retry'] is True else ''} "
                                      f"{('ERR ' + row['error'][:90]) if not row['ok'] else ''}", flush=True)
            if device_seen:
                (out / f"device-{key}.json").write_text(json.dumps(device_seen, indent=2))
        finally:
            if args.reverse:
                adb(serial, "reverse", "--remove", "tcp:8443", check=False)
            if started:
                shutdown(serial, started)
        with open(csv_path, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=COLUMNS)
            w.writeheader()
            w.writerows(rows)


if __name__ == "__main__":
    main()
