"""Cross-check PrivacyScope's handshake export against an independent packet capture.

Written separately from the app's Kotlin parser (from RFC 8446 / RFC 793, standard library only),
so a bug in one is unlikely to be repeated in the other. It is a pre-check for the
"labels verified by hand" gate, not a replacement: spot-check a sample in Wireshark as well.

Scope: TLS over TCP only. QUIC Initials are encrypted with keys derived from the DCID; checking
those needs Wireshark (it decrypts Initials itself) or an AES implementation, which the standard
library does not have.

Usage:
    python validate_pcap.py capture.pcap privacyscope-handshakes.csv [--slack 3.0] [--offset S] [--out matches.csv]

The capture can be taken on the host (the emulator relays guest traffic through host sockets)
or on the phone's upstream network. Connections are matched on destination IP, port and SNI,
and the nearest start time within --slack seconds, after correcting for the difference between the
two clocks (estimated as the median gap between same-destination connections, or given with --offset).
"""
from __future__ import annotations

import argparse
import csv
import struct
import sys
from dataclasses import dataclass, field

HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
EXT_SNI, EXT_GROUPS, EXT_VERSIONS, EXT_KEY_SHARE, EXT_ECH = 0, 10, 43, 51, 0xFE0D
PQ_GROUPS = {0x11EB, 0x11EC, 0x11ED, 0x0200, 0x0201, 0x0202, 0x6399}


def is_grease(v: int) -> bool:
    return (v >> 8) == (v & 0xFF) and (v & 0x0F) == 0x0A


# ---------------------------------------------------------------- pcap / packets

def read_pcap(path: str):
    """Yields (timestamp_seconds, ip_packet_bytes). Supports classic pcap, Ethernet / raw / Linux SLL."""
    with open(path, "rb") as f:
        data = f.read()
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise SystemExit("not a classic pcap file (save as pcap, not pcapng)")
    nano = magic in (b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d")
    linktype = struct.unpack(endian + "I", data[20:24])[0]
    off = 24
    while off + 16 <= len(data):
        sec, frac, incl, _ = struct.unpack(endian + "IIII", data[off:off + 16])
        frame = data[off + 16:off + 16 + incl]
        off += 16 + incl
        ts = sec + frac / (1e9 if nano else 1e6)
        if linktype == 1:  # Ethernet, maybe one VLAN tag
            etype, body = struct.unpack(">H", frame[12:14])[0], frame[14:]
            if etype == 0x8100:
                etype, body = struct.unpack(">H", frame[16:18])[0], frame[18:]
        elif linktype == 113:  # Linux cooked
            etype, body = struct.unpack(">H", frame[14:16])[0], frame[16:]
        elif linktype in (101, 12):  # raw IP
            etype, body = 0x0800, frame
        elif linktype == 0:  # BSD loopback / null
            etype, body = 0x0800, frame[4:]
        else:
            raise SystemExit(f"unsupported link type {linktype}")
        if etype == 0x0800 and body and body[0] >> 4 == 4:
            yield ts, body


@dataclass
class Stream:
    """One direction of a TCP connection, reassembled by sequence number."""
    isn: int | None = None
    segments: dict = field(default_factory=dict)

    def add(self, seq: int, payload: bytes, syn: bool):
        if syn:
            self.isn = (seq + 1) & 0xFFFFFFFF
            return
        if payload:
            self.segments.setdefault(seq, payload)

    def bytes(self, limit: int = 65536) -> bytes:
        if not self.segments:
            return b""
        start = self.isn if self.isn is not None else min(self.segments)
        out = bytearray()
        pos = start
        pending = dict(self.segments)
        while len(out) < limit:
            # the segment covering pos (retransmissions may overlap)
            hit = None
            for s, p in pending.items():
                rel = (pos - s) & 0xFFFFFFFF
                if rel < len(p):
                    hit = (s, p, rel)
                    break
            if hit is None:
                break
            s, p, rel = hit
            out += p[rel:]
            pos = (pos + len(p) - rel) & 0xFFFFFFFF
            del pending[s]
        return bytes(out)


@dataclass
class Conn:
    client: tuple
    server: tuple
    start: float
    up: Stream = field(default_factory=Stream)
    down: Stream = field(default_factory=Stream)


def tcp_connections(path: str, port: int | None = None) -> list[Conn]:
    conns: dict[tuple, Conn] = {}
    for ts, ip in read_pcap(path):
        if ip[9] != 6:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        if struct.unpack(">H", ip[6:8])[0] & 0x3FFF:
            continue  # fragment
        src, dst = ip[12:16], ip[16:20]
        tcp = ip[ihl:total]
        sp, dp, seq = struct.unpack(">HHI", tcp[:8])
        flags = tcp[13]
        payload = tcp[(tcp[12] >> 4) * 4:]
        syn, ack = bool(flags & 0x02), bool(flags & 0x10)
        a, b = (src, sp), (dst, dp)
        if (a, b) in conns:
            conns[(a, b)].up.add(seq, payload, syn)
        elif (b, a) in conns:
            conns[(b, a)].down.add(seq, payload, syn)
        elif syn and not ack:
            if port is not None and dp != port:
                continue
            c = Conn(a, b, ts)
            c.up.add(seq, payload, True)
            conns[(a, b)] = c
    return list(conns.values())


# ---------------------------------------------------------------- TLS

class Reader:
    def __init__(self, b: bytes):
        self.b, self.i = b, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.b):
            raise ValueError("short")
        out = self.b[self.i:self.i + n]
        self.i += n
        return out

    def u8(self): return self.take(1)[0]
    def u16(self): return struct.unpack(">H", self.take(2))[0]
    def u24(self): return int.from_bytes(self.take(3), "big")
    def left(self): return len(self.b) - self.i


def handshake_messages(stream: bytes):
    """Handshake messages from the cleartext records at the start of a stream (stops at encrypted data)."""
    hs = bytearray()
    i = 0
    while i + 5 <= len(stream):
        ctype, length = stream[i], struct.unpack(">H", stream[i + 3:i + 5])[0]
        body = stream[i + 5:i + 5 + length]
        i += 5 + length
        if ctype == 20:  # change_cipher_spec
            continue
        if ctype != 22:
            break
        hs += body
    msgs, j = [], 0
    while j + 4 <= len(hs):
        mtype, mlen = hs[j], int.from_bytes(hs[j + 1:j + 4], "big")
        if j + 4 + mlen > len(hs):
            break
        msgs.append((mtype, bytes(hs[j + 4:j + 4 + mlen])))
        j += 4 + mlen
    return msgs


def extensions(r: Reader):
    if r.left() == 0:
        return {}
    ext = Reader(r.take(r.u16()))
    out = {}
    while ext.left():
        t = ext.u16()
        out[t] = ext.take(ext.u16())
    return out


def parse_client_hello(body: bytes) -> dict:
    r = Reader(body)
    r.take(2 + 32)
    r.take(r.u8())
    r.take(r.u16())
    r.take(r.u8())
    ext = extensions(r)
    sni = None
    if EXT_SNI in ext:
        s = Reader(ext[EXT_SNI])
        s.u16()
        if s.u8() == 0:
            sni = s.take(s.u16()).decode("ascii", "replace").lower()
    groups = []
    if EXT_GROUPS in ext:
        g = Reader(ext[EXT_GROUPS])
        n = g.u16()
        groups = [g.u16() for _ in range(n // 2)]
    shares = []
    if EXT_KEY_SHARE in ext:
        k = Reader(ext[EXT_KEY_SHARE])
        k.u16()
        while k.left():
            shares.append(k.u16())
            k.take(k.u16())
    offered = []
    for v in groups + shares:
        if not is_grease(v) and v not in offered:
            offered.append(v)
    return {"sni": sni, "offered": offered, "ech": EXT_ECH in ext}


def parse_server_hello(body: bytes) -> dict:
    r = Reader(body)
    legacy = r.u16()
    hrr = r.take(32) == HRR_RANDOM
    r.take(r.u8())
    r.u16()
    r.u8()
    ext = extensions(r)
    version = struct.unpack(">H", ext[EXT_VERSIONS][:2])[0] if EXT_VERSIONS in ext else legacy
    group = struct.unpack(">H", ext[EXT_KEY_SHARE][:2])[0] if EXT_KEY_SHARE in ext else None
    return {"hrr": hrr, "version": version, "group": group}


def analyse(conn: Conn) -> dict | None:
    up = handshake_messages(conn.up.bytes())
    down = handshake_messages(conn.down.bytes())
    ch = next((parse_client_hello(b) for t, b in up if t == 1), None)
    if ch is None:
        return None
    hrr_group = selected = version = None
    for t, b in down:
        if t != 2:
            continue
        sh = parse_server_hello(b)
        if sh["hrr"]:
            hrr_group = sh["group"]
        else:
            selected, version = sh["group"], sh["version"]
            break
    return {**ch, "hrr_group": hrr_group, "selected": selected, "version": version}


def expected_label(a: dict) -> str:
    """The CLAUDE.md table, applied to what the capture shows. ECH does not change the label."""
    if a["selected"] is None:
        return "UNKNOWN"
    if a["selected"] in PQ_GROUPS:
        return "PQ_PROTECTED"
    if any(g in PQ_GROUPS for g in a["offered"]):
        return "PQ_CAPABLE_NOT_USED"
    return "CLASSICAL_ONLY"


# ---------------------------------------------------------------- matching

def hexg(v):
    return "" if v is None else f"0x{v:04x}"


def same_destination(r: dict, c: Conn, a: dict) -> bool:
    if c.server[1] != int(r["dst_port"]) or ".".join(map(str, c.server[0])) != r["dst_ip"]:
        return False
    return r["host_source"] != "sni" or a["sni"] == r["host"]


def estimate_offset(rows: list, seen: list) -> float:
    """Median of (capture time - export time) over each row's nearest same-destination connection.

    The phone or emulator clock and the capture host's clock usually differ by a few seconds.
    """
    diffs = []
    for r in rows:
        t = int(r["timestamp_ms"]) / 1000.0
        ds = [c.start - t for c, a in seen if same_destination(r, c, a)]
        if ds:
            diffs.append(min(ds, key=abs))
    if not diffs:
        return 0.0
    diffs.sort()
    return diffs[len(diffs) // 2]


def match(pcap: str, export: str, slack: float, offset: float | None = None):
    rows = [r for r in csv.DictReader(open(export, newline="")) if r["transport"] == "tcp"]
    seen = []
    for c in tcp_connections(pcap):
        try:
            a = analyse(c)
        except (ValueError, IndexError, struct.error):
            a = None
        if a is not None:
            seen.append((c, a))
    if offset is None:
        offset = estimate_offset(rows, seen)
    used = set()
    results = []
    for i, r in enumerate(rows):
        t = int(r["timestamp_ms"]) / 1000.0 + offset
        best = None
        for j, (c, a) in enumerate(seen):
            if j in used or not same_destination(r, c, a):
                continue
            d = abs(c.start - t)
            if d <= slack and (best is None or d < best[0]):
                best = (d, j)
        if best is None:
            results.append((r, None))
            continue
        used.add(best[1])
        results.append((r, seen[best[1]][1]))
    return results, len(seen), offset


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("export")
    ap.add_argument("--slack", type=float, default=3.0, help="max start-time difference in seconds")
    ap.add_argument("--offset", type=float, default=None,
                    help="capture clock minus export clock, seconds (default: estimated from the data)")
    ap.add_argument("--out", help="write the per-connection comparison as CSV")
    args = ap.parse_args(argv)

    results, captured, offset = match(args.pcap, args.export, args.slack, args.offset)
    checks = ("offered_groups", "selected_group", "retry_requested_group", "ech")
    agree = disagree = unmatched = 0
    lines = []
    for r, a in results:
        if a is None:
            unmatched += 1
            lines.append({**{k: r[k] for k in ("timestamp_utc", "host", "dst_ip")}, "status": "no match in pcap"})
            continue
        ours = {
            "offered_groups": r["offered_groups"],
            "selected_group": r["selected_group"],
            "retry_requested_group": r["retry_requested_group"],
            "ech": r["ech"],
        }
        theirs = {
            "offered_groups": ";".join(hexg(g) for g in a["offered"]),
            "selected_group": hexg(a["selected"]),
            "retry_requested_group": hexg(a["hrr_group"]),
            "ech": "true" if a["ech"] else "false",
        }
        diffs = [k for k in checks if ours[k] != theirs[k]]
        # Label check: what the capture implies (ECH does not change it; see CLAUDE.md).
        want = expected_label(a)
        if r["pq_label"] != want and r["handshake_state"] != "IN_PROGRESS":
            diffs.append(f"pq_label {r['pq_label']} vs {want}")
        if diffs:
            disagree += 1
        else:
            agree += 1
        lines.append({
            "timestamp_utc": r["timestamp_utc"], "host": r["host"], "dst_ip": r["dst_ip"],
            "status": "agree" if not diffs else "DISAGREE: " + ", ".join(diffs),
            "app_selected": ours["selected_group"], "pcap_selected": theirs["selected_group"],
            "app_label": r["pq_label"], "pcap_label": want,
        })

    matched = agree + disagree
    print(f"TCP rows in export: {len(results)}; TLS connections in pcap: {captured}; clock offset {offset:+.3f} s")
    print(f"matched {matched}, unmatched {unmatched}")
    if matched:
        print(f"agreement: {agree}/{matched} = {agree / matched:.1%}")
    for l in lines:
        if l["status"] != "agree":
            print(f"  {l['timestamp_utc']}  {l['host']}  {l['status']}")
    if args.out:
        with open(args.out, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=sorted({k for l in lines for k in l}))
            w.writeheader()
            w.writerows(lines)
    return 0 if disagree == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
