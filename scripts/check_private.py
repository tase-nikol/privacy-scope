#!/usr/bin/env python3
"""Checks that nothing private is in the repository before a release.

  python3 scripts/check_private.py            # files that would be committed (tracked + untracked, not ignored)
  python3 scripts/check_private.py --history  # also every file committed on any branch, tag or remote branch

Fails (exit 1) on:
  - captures, key stores, databases, APKs (by extension), except the allow-listed files below;
  - private key blocks;
  - signing properties, .env files;
  - absolute home-directory paths (/Users/<name>/, /home/<name>/), which name the person who ran something;
  - PrivacyScope handshake exports (CSV with the export header) outside the allow-list.
Warns on e-mail addresses (they may be intended, e.g. in a licence text).

The allow-list holds files that were checked by hand and are meant to be public. Add to it only
after looking at the file.
"""
import argparse
import re
import subprocess
import sys

ALLOWED = {
    # Anonymised single-connection test fixtures: client 192.0.2.1 (TEST-NET-1), timestamps zeroed.
    "app/src/test/resources/pcap/quic-classical.pcap",
    "app/src/test/resources/pcap/quic-pq.pcap",
    "app/src/test/resources/pcap/tls-capable-not-used.pcap",
    "app/src/test/resources/pcap/tls-classical-only.pcap",
    "app/src/test/resources/pcap/tls-hrr.pcap",
    "app/src/test/resources/pcap/tls-pq-split.pcap",
    # Loopback capture of the libmatrix test server only (port 8443, test apps on emulators).
    "research/libmatrix/results/sample.pcap",
    # React Native's public template debug key, identical in every React Native project.
    "research/libmatrix/rn_app/android/app/debug.keystore",
    # App export of a scripted emulator session (test sites only), evidence for the Paper A validation.
    "research/paperA/validation/validation-2026-12-29.csv",
}

PRIVATE_EXT = re.compile(r"\.(pcap|pcapng|cap|jks|keystore|p12|pfx|key|sqlite|sqlite3|db|parquet|apk|aab|hprof)$", re.I)
PRIVATE_NAME = re.compile(r"(^|/)(keystore\.properties|signing\.properties|\.env(\..*)?|local\.properties)$")
PRIVATE_KEY = re.compile(rb"-----BEGIN ([A-Z ]+ )?PRIVATE KEY-----")
HOME_PATH = re.compile(rb"/(Users|home)/(?!runner/|USER|user/|<)[A-Za-z0-9._-]+/")
EXPORT_HEADER = b"timestamp_utc,timestamp_ms,app_package"
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Addresses that are part of standard texts (licences) or tooling, not personal.
EMAIL_OK = re.compile(rb"@(fsf\.org|gnu\.org|anthropic\.com|creativecommons\.org|example\.(com|org)|users\.noreply\.github\.com)$")
# Kotlin's labelled this (this@Outer.member) looks like an address.
EMAIL_SKIP = re.compile(rb"^this@")


def git(*args):
    return subprocess.run(["git", *args], capture_output=True, check=True).stdout


def current_files():
    out = git("ls-files", "-z", "--cached", "--others", "--exclude-standard")
    return [p.decode() for p in out.split(b"\0") if p]


def check_content(path, data, problems, warnings):
    if PRIVATE_KEY.search(data):
        problems.append(f"{path}: private key block")
    if b"\0" in data[:8000]:
        return  # binary: names and extensions only
    m = HOME_PATH.search(data)
    if m:
        problems.append(f"{path}: home-directory path {m.group(0).decode(errors='replace')}")
    if data.startswith(EXPORT_HEADER) and path not in ALLOWED:
        problems.append(f"{path}: PrivacyScope handshake export")
    for e in sorted({e for e in EMAIL.findall(data) if not EMAIL_OK.search(e) and not EMAIL_SKIP.search(e)}):
        warnings.append(f"{path}: e-mail address {e.decode(errors='replace')}")


def check_name(path, problems):
    if path in ALLOWED:
        return
    if PRIVATE_EXT.search(path):
        problems.append(f"{path}: capture, key store, database or package file")
    if PRIVATE_NAME.search(path):
        problems.append(f"{path}: signing or environment settings")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--history", action="store_true", help="also check every file in every commit of every branch, tag and remote branch")
    args = ap.parse_args()
    problems, warnings = [], []
    files = current_files()
    for path in files:
        check_name(path, problems)
        try:
            with open(path, "rb") as f:
                check_content(path, f.read(), problems, warnings)
        except (IsADirectoryError, FileNotFoundError):
            pass
    print(f"checked {len(files)} files")
    if args.history:
        seen = set()
        # Branches, tags and remote branches (what is or will be published); not local backup refs.
        lines = git("rev-list", "--objects", "--branches", "--tags", "--remotes").decode().splitlines()
        blobs = [l.split(" ", 1) for l in lines if " " in l]
        for sha, path in blobs:
            if (sha, path) in seen or git("cat-file", "-t", sha).strip() != b"blob":
                continue
            seen.add((sha, path))
            before = len(problems)
            check_name(path, problems)
            check_content(path, git("cat-file", "-p", sha), problems, warnings)
            for i in range(before, len(problems)):
                problems[i] = "history: " + problems[i]
        print(f"checked {len(seen)} files in history")
    for w in sorted(set(warnings)):
        print("WARN ", w)
    for p in sorted(set(problems)):
        print("FAIL ", p)
    print("OK: nothing private found" if not problems else f"{len(set(problems))} problem(s)")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
