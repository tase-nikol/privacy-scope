"""Label every TLS (TCP) and QUIC handshake in a capture with tshark, and compare with PrivacyScope's export.

Independent of the app and of validate_pcap.py: all handshake facts come from tshark's own dissectors
(it reassembles TCP and decrypts QUIC Initial packets itself). Only these fields are used:

    ClientHello:  tls.handshake.extensions_server_name, tls.handshake.extensions_supported_group,
                  tls.handshake.extensions_key_share_group
    ServerHello:  tls.handshake.extensions_key_share_group, tls.handshake.extensions.supported_version,
                  tls.handshake.random (a HelloRetryRequest is a ServerHello whose random is the
                  RFC 8446 section 4.1.3 constant; tshark has no separate field for it)
    HelloRetryRequest: tls.handshake.extensions_key_share_selected_group (the group it asks for)

The label rule is the table in CLAUDE.md:

    PQ_PROTECTED         the real ServerHello's key_share group is a hybrid ML-KEM group
                         (0x11EC, 0x11EB; 0x6399 is the obsolete draft, still PQ)
    PQ_CAPABLE_NOT_USED  the ClientHello offered one of those groups, the server selected a classical one
    CLASSICAL_ONLY       no such group offered, the server selected a classical one
    UNKNOWN              no ServerHello, or a TLS 1.3 ServerHello without a key share
    (ECH does not change the label. A TLS 1.2 ServerHello has no key_share; its key exchange is classical.)

Connections are matched to export rows on destination IP, port, transport and SNI, and the nearest
start time after correcting the clock offset between phone and capture host (median, printed).
Connections that match no export row are other traffic on the capture host: they are only counted,
never printed.

Usage:
    python validate_tshark.py capture.pcap privacyscope-handshakes.csv [--slack 3] [--offset S] [--out FILE]
Requires tshark (Wireshark) on PATH.
"""
from __future__ import annotations

import argparse
import csv
import statistics
import subprocess
import sys
from dataclasses import dataclass, field

HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
PQ_GROUPS = {0x11EC, 0x11EB, 0x6399}  # CLAUDE.md, "Named groups"
TLS13 = 0x0304

FIELDS = [
    "frame.time_epoch", "ip.src", "ip.dst", "tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport",
    "tcp.stream", "udp.stream", "tls.handshake.type", "tls.handshake.extensions_server_name",
    "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group",
    "tls.handshake.random", "tls.handshake.extensions.supported_version",
    "tls.handshake.extensions_key_share_selected_group",
]


def grease(v: int) -> bool:
    return (v >> 8) == (v & 0xFF) and (v & 0x0F) == 0x0A


def ints(s: str) -> list[int]:
    return [int(x, 0) for x in s.split(",") if x]


@dataclass
class Handshake:
    transport: str
    stream: int
    start: float
    client: str = ""
    server: str = ""
    port: int = 0
    sni: str | None = None
    offered: list[int] = field(default_factory=list)
    hrr: bool = False
    hrr_group: int | None = None
    selected: int | None = None
    version: int | None = None
    server_hello: bool = False

    def label(self) -> str:
        if not self.server_hello:
            return "UNKNOWN"
        if self.selected is None:
            if self.version == TLS13:
                return "UNKNOWN"  # PSK-only: no key exchange to judge
            # TLS 1.2 or earlier: classical key exchange; fall through with no group
        elif self.selected in PQ_GROUPS:
            return "PQ_PROTECTED"
        return "PQ_CAPABLE_NOT_USED" if any(g in PQ_GROUPS for g in self.offered) else "CLASSICAL_ONLY"


def run_tshark(pcap: str) -> list[dict]:
    cmd = ["tshark", "-r", pcap, "-2", "-n", "-Y", "tls.handshake.type == 1 || tls.handshake.type == 2",
           "-T", "fields", "-E", "separator=\t", "-E", "aggregator=,", "-E", "occurrence=a"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
    return [dict(zip(FIELDS, line.split("\t"))) for line in out.splitlines() if line]


def handshakes(pcap: str) -> list[Handshake]:
    conns: dict[tuple, Handshake] = {}
    for r in run_tshark(pcap):
        transport = "tcp" if r["tcp.stream"] else "quic"
        stream = int(r["tcp.stream"] or r["udp.stream"])
        key = (transport, stream)
        types = ints(r["tls.handshake.type"])
        ts = float(r["frame.time_epoch"])
        sport = int(r["tcp.srcport"] or r["udp.srcport"])
        dport = int(r["tcp.dstport"] or r["udp.dstport"])
        if 1 in types:
            hs = conns.get(key)
            if hs is None:  # first ClientHello of the connection; a second one follows an HRR
                hs = conns[key] = Handshake(transport, stream, ts, r["ip.src"], r["ip.dst"], dport)
                hs.sni = r["tls.handshake.extensions_server_name"].split(",")[0] or None
                offered = ints(r["tls.handshake.extensions_supported_group"]) + ints(r["tls.handshake.extensions_key_share_group"])
                hs.offered = list(dict.fromkeys(g for g in offered if not grease(g)))
        elif 2 in types:
            hs = conns.get(key)
            if hs is None or hs.server_hello or r["ip.src"] != hs.server or sport != hs.port:
                continue
            group = ints(r["tls.handshake.extensions_key_share_group"])
            if r["tls.handshake.random"].split(",")[0].lower() == HRR_RANDOM:
                hs.hrr = True
                asked = ints(r["tls.handshake.extensions_key_share_selected_group"])
                hs.hrr_group = asked[0] if asked else None
                continue
            hs.server_hello = True
            hs.selected = group[0] if group else None
            versions = ints(r["tls.handshake.extensions.supported_version"])
            hs.version = versions[0] if versions else None
    return list(conns.values())


def hexg(v: int | None) -> str:
    return "" if v is None else f"0x{v:04x}"


def same_destination(row: dict, hs: Handshake) -> bool:
    return (row["transport"] == hs.transport and row["dst_ip"] == hs.server and int(row["dst_port"]) == hs.port
            and (row["host_source"] != "sni" or row["host"] == hs.sni))


def match(rows: list[dict], found: list[Handshake], slack: float, offset: float | None):
    if offset is None:
        gaps = []
        for row in rows:
            t = int(row["timestamp_ms"]) / 1000
            ds = [hs.start - t for hs in found if same_destination(row, hs)]
            if ds:
                gaps.append(min(ds, key=abs))
        offset = statistics.median(gaps) if gaps else 0.0
    used, pairs = set(), []
    for row in sorted(rows, key=lambda r: int(r["timestamp_ms"])):
        t = int(row["timestamp_ms"]) / 1000 + offset
        best = None
        for i, hs in enumerate(found):
            if i in used or not same_destination(row, hs):
                continue
            d = abs(hs.start - t)
            if d <= slack and (best is None or d < best[0]):
                best = (d, i)
        if best:
            used.add(best[1])
        pairs.append((row, found[best[1]] if best else None))
    return pairs, offset, len(found) - len(used)


def compare(row: dict, hs: Handshake) -> list[str]:
    diffs = []
    if set(ints(row["offered_groups"].replace(";", ","))) != set(hs.offered):
        diffs.append(f"offered {row['offered_groups']} vs {';'.join(hexg(g) for g in hs.offered)}")
    if row["selected_group"] != hexg(hs.selected):
        diffs.append(f"selected {row['selected_group'] or '-'} vs {hexg(hs.selected) or '-'}")
    if (row["hello_retry"] == "true") != hs.hrr:
        diffs.append(f"hello_retry {row['hello_retry']} vs {str(hs.hrr).lower()}")
    if row["retry_requested_group"] != hexg(hs.hrr_group):
        diffs.append(f"retry_group {row['retry_requested_group'] or '-'} vs {hexg(hs.hrr_group) or '-'}")
    if row["handshake_state"] != "IN_PROGRESS" and row["pq_label"] != hs.label():
        diffs.append(f"label {row['pq_label']} vs {hs.label()}")
    return diffs


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("export")
    ap.add_argument("--slack", type=float, default=3.0, help="max start-time difference after offset, seconds")
    ap.add_argument("--offset", type=float, help="capture clock minus export clock, seconds (default: estimated)")
    ap.add_argument("--out", help="write the per-row comparison (export rows only) as CSV")
    args = ap.parse_args(argv)

    rows = [r for r in csv.DictReader(open(args.export, newline="")) if r["transport"] in ("tcp", "quic")]
    found = handshakes(args.pcap)
    pairs, offset, other = match(rows, found, args.slack, args.offset)
    print(f"tshark handshakes: {len(found)} (tcp {sum(h.transport == 'tcp' for h in found)}, "
          f"quic {sum(h.transport == 'quic' for h in found)}); clock offset {offset:+.3f} s; "
          f"{other} not in the export (other traffic, not listed)")

    lines, failed = [], False
    for transport in ("tcp", "quic"):
        sub = [(r, hs) for r, hs in pairs if r["transport"] == transport]
        matched = [(r, hs) for r, hs in sub if hs]
        results = [(r, hs, compare(r, hs)) for r, hs in matched]
        agree = sum(not d for *_, d in results)
        labels = {}
        for r, hs, _ in results:
            labels[hs.label()] = labels.get(hs.label(), 0) + 1
        rate = f"{agree / len(matched):.1%}" if matched else "n/a"
        print(f"\n{transport.upper()}: export rows {len(sub)}, matched {len(matched)}, "
              f"agree {agree}/{len(matched)} = {rate}; tshark labels {dict(sorted(labels.items()))}")
        for r, hs in sub:
            if hs is None:
                print(f"  unmatched: {r['timestamp_utc']} {r['host']}:{r['dst_port']}")
                lines.append({"transport": transport, "timestamp_utc": r["timestamp_utc"], "host": r["host"], "status": "no match"})
        for r, hs, d in results:
            if d:
                failed = True
                print(f"  DISAGREE {r['timestamp_utc']} {r['host']}: {'; '.join(d)}")
            lines.append({
                "transport": transport, "timestamp_utc": r["timestamp_utc"], "host": r["host"],
                "status": "agree" if not d else "disagree: " + "; ".join(d),
                "app_selected": r["selected_group"], "tshark_selected": hexg(hs.selected),
                "app_label": r["pq_label"], "tshark_label": hs.label(),
            })
    if args.out:
        with open(args.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=["transport", "timestamp_utc", "host", "status", "app_selected",
                                              "tshark_selected", "app_label", "tshark_label"])
            w.writeheader()
            w.writerows(lines)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
