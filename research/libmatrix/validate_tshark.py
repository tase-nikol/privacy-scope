#!/usr/bin/env python3
"""Check the mirror's records against an independent reading of the same handshakes by tshark.

  python3 validate_tshark.py results/sample.pcap results/mirror.jsonl [--matrix results/matrix.csv]

The pcap is a loopback capture of port 8443 taken during a run (run_matrix.py --pcap). For every TCP
connection tshark sees (matched to the mirror's log by client port and time), it reads the ClientHello's supported_groups and key_share groups and the
server's selected group (ServerHello key_share in TLS 1.3, ServerKeyExchange named curve in TLS 1.2),
and whether the server sent a HelloRetryRequest. These are compared field by field. With --matrix, each matched connection's label is
recomputed from the tshark fields and compared with the CSV.
"""
import argparse
import csv
import json
import shutil
import subprocess
import sys
from collections import defaultdict

TSHARK = shutil.which("tshark") or "/opt/homebrew/bin/tshark"
HRR_RANDOM = "cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c"
PQ_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x6399, 0x0200, 0x0201, 0x0202}
FIELDS = [
    "frame.time_epoch", "tcp.stream", "tcp.srcport", "tcp.dstport", "tls.handshake.type", "tls.handshake.random",
    "tls.handshake.extensions_supported_group", "tls.handshake.extensions_key_share_group",
    "tls.handshake.extensions_key_share_selected_group", "tls.handshake.server_named_curve",
]


def grease(v):
    return (v & 0x0F0F) == 0x0A0A and (v >> 8) == (v & 0xFF)


def ints(field):
    out = []
    for x in field.split(","):
        x = x.strip()
        if x:
            out.append(int(x, 0))
    return out


def tshark_view(pcap, port):
    cmd = [TSHARK, "-r", pcap, "-o", "tcp.desegment_tcp_streams:TRUE",
           "-d", f"tcp.port=={port},tls", "-Y", "tls.handshake", "-T", "fields", "-E", "separator=\t", "-E", "occurrence=a"]
    for f in FIELDS:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    conns = defaultdict(lambda: {"offered": None, "shares": None, "selected": None, "hrr": False, "client_port": None})
    for line in out.splitlines():
        cols = (line.split("\t") + [""] * len(FIELDS))[:len(FIELDS)]
        rec = dict(zip(FIELDS, cols))
        stream = rec["tcp.stream"]
        types = [t for t in rec["tls.handshake.type"].split(",") if t]
        randoms = [r.replace(":", "").lower() for r in rec["tls.handshake.random"].split(",") if r]
        c = conns[stream]
        if "1" in types and c["offered"] is None:  # first ClientHello only
            c["client_port"] = int(rec["tcp.srcport"])
            c["time_ms"] = float(rec["frame.time_epoch"]) * 1000
            c["offered"] = [g for g in ints(rec["tls.handshake.extensions_supported_group"]) if not grease(g)]
            c["shares"] = [g for g in ints(rec["tls.handshake.extensions_key_share_group"]) if not grease(g)]
        if "2" in types:
            if HRR_RANDOM in randoms:
                c["hrr"] = True  # a HelloRetryRequest: its group is in key_share_selected_group; the real ServerHello follows
            else:
                # In a ServerHello, tshark puts the server's key share group in extensions_key_share_group.
                sel = ints(rec["tls.handshake.extensions_key_share_group"])
                if sel:
                    c["selected"] = sel[0]
        if "12" in types and c["selected"] is None:
            curve = ints(rec["tls.handshake.server_named_curve"])
            if curve:
                c["selected"] = curve[0]
    return [c for c in conns.values() if c["client_port"] is not None]


def sessions(mirror):
    """Splits the mirror log into server sessions: conn_id restarts at 1 whenever the mirror restarts."""
    out, prev = [], None
    for r in mirror:
        if prev is None or r["conn_id"] <= prev:
            out.append([])
        out[-1].append(r)
        prev = r["conn_id"]
    return out


def label(offered, selected):
    if selected is None:
        return "UNKNOWN"
    if selected in PQ_GROUPS:
        return "PQ_PROTECTED"
    return "PQ_CAPABLE_NOT_USED" if any(g in PQ_GROUPS for g in offered) else "CLASSICAL_ONLY"


def hexlist(values):
    return [int(v, 16) for v in values if not grease(int(v, 16))]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("mirror_log")
    ap.add_argument("--matrix")
    ap.add_argument("--port", type=int, default=8443)
    args = ap.parse_args()

    view = tshark_view(args.pcap, args.port)
    mirror = [json.loads(line) for line in open(args.mirror_log) if line.strip()]
    # tshark -> mirror: same client port, ClientHello within 10 s (both are host clocks). Ports are
    # reused over a long run, so the port alone is not enough.
    by_port = defaultdict(list)
    for r in mirror:
        by_port[int(r["peer"].rsplit(":", 1)[1])].append(r)

    def find(t):
        cands = [r for r in by_port.get(t["client_port"], []) if abs(r["server_time_ms"] - t["time_ms"]) < 10_000]
        return min(cands, key=lambda r: abs(r["server_time_ms"] - t["time_ms"])) if cands else None

    # matrix row -> mirror record: conn_ids are unique within a mirror session, and the sessions run in
    # the order the (image, server_config) pairs first appear in the CSV.
    matrix = {}
    if args.matrix:
        rows = list(csv.DictReader(open(args.matrix)))
        order = []
        for row in rows:
            k = (row["image"], row.get("server_config", "default"))
            if k not in order:
                order.append(k)
        sess = sessions(mirror)
        if len(sess) != len(order):
            sys.exit(f"{len(sess)} mirror sessions but {len(order)} (image, config) pairs in the CSV: cannot join")
        index = {id(r): i for i, sl in enumerate(sess) for r in sl}
        for row in rows:
            si = order.index((row["image"], row.get("server_config", "default")))
            for cid in filter(None, row["conn_ids"].split(";")):
                matrix[(si, int(cid))] = row

    checked = agree = 0
    fields_bad = defaultdict(int)
    label_checked = label_agree = 0
    unmatched = 0
    for t in sorted(view, key=lambda t: t["time_ms"]):
        m = find(t)
        if m is None:
            unmatched += 1
            continue
        if not m.get("client_hello_seen"):
            continue
        checked += 1
        diffs = []
        if t["offered"] != hexlist(m["offered_groups"]):
            diffs.append("offered_groups")
        if t["shares"] != hexlist(m["key_share_groups"]):
            diffs.append("key_share_groups")
        m_sel = int(m["selected_group"], 16) if m.get("selected_group") else None
        if t["selected"] != m_sel:
            diffs.append("selected_group")
        if t["hrr"] != m["hello_retry"]:
            diffs.append("hello_retry")
        if diffs:
            for d in diffs:
                fields_bad[d] += 1
            print(f"DISAGREE conn {m['conn_id']} port {t['client_port']}: {', '.join(diffs)}; tshark={t} mirror="
                  f"{ {k: m[k] for k in ('offered_groups', 'key_share_groups', 'selected_group', 'hello_retry')} }")
        else:
            agree += 1
        row = matrix.get((index[id(m)], m["conn_id"])) if args.matrix else None
        if row is not None and row["label"] not in ("NO_CONNECTION", "NO_CLIENT_HELLO"):
            label_checked += 1
            mine = label(t["offered"], t["selected"])
            if mine == row["label"]:
                label_agree += 1
            else:
                print(f"LABEL DISAGREE conn {m['conn_id']} ({row['image']} {row.get('server_config')} {row['client']} "
                      f"{row['variant']}): csv={row['label']} tshark={mine}")

    print(f"connections with a ClientHello in both: {checked}; all fields agree: {agree}/{checked}")
    if fields_bad:
        print("disagreements by field:", dict(fields_bad))
    if unmatched:
        print(f"tshark connections with no mirror record: {unmatched}")
    if args.matrix:
        print(f"labels recomputed from tshark fields: {label_agree}/{label_checked} agree with matrix.csv")
    sys.exit(0 if agree == checked and label_agree == label_checked and checked > 0 else 1)


if __name__ == "__main__":
    main()
