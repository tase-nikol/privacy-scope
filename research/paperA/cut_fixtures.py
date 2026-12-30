"""Cut small, anonymised pcap fixtures for the app's integration tests from a validation capture.

Each fixture holds one connection, chosen by server IP, port, transport and start time (the export's
timestamp plus the clock offset validate_pcap.py reports). Only the handshake is kept:

- TCP: SYN / SYN-ACK and the payload bytes up to the first encrypted record in each direction
  (payloads are cut at that point), so no application data or certificates are kept.
- QUIC: the client's first flight and the server's Initial-bearing datagrams up to the first one
  without an Initial, each cut to its Initial packets; coalesced Handshake packets are dropped.

Anonymisation: Ethernet headers are dropped (no MAC addresses), the client's address is replaced by
192.0.2.1 (RFC 5737 documentation range), timestamps start at zero. Server addresses are kept: they are
the public test sites. Checksums are recomputed.

Usage:
    python cut_fixtures.py capture.pcap OUT_DIR --offset 6.941 \
        name:tcp:SERVER_IP:EXPORT_TIMESTAMP_MS [name:quic:SERVER_IP:EXPORT_TIMESTAMP_MS ...]
"""
from __future__ import annotations

import argparse
import os
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from validate_pcap import read_pcap  # noqa: E402

ANON_CLIENT = bytes([192, 0, 2, 1])


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    s = sum(struct.unpack(f">{len(data) // 2}H", data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def rebuild(ip: bytes, src: bytes, dst: bytes, transport: bytes) -> bytes:
    """IPv4 header (no options) + transport, with addresses replaced and checksums recomputed."""
    proto = ip[9]
    hdr = bytearray(ip[:20])
    hdr[0] = 0x45
    struct.pack_into(">H", hdr, 2, 20 + len(transport))
    hdr[12:16], hdr[16:20] = src, dst
    struct.pack_into(">H", hdr, 10, 0)
    struct.pack_into(">H", hdr, 10, checksum(bytes(hdr)))
    t = bytearray(transport)
    ck_off = 16 if proto == 6 else 6
    struct.pack_into(">H", t, ck_off, 0)
    if proto == 17:
        struct.pack_into(">H", t, 4, len(t))
    pseudo = src + dst + bytes([0, proto]) + struct.pack(">H", len(t))
    ck = checksum(pseudo + bytes(t))
    struct.pack_into(">H", t, ck_off, ck if (ck or proto == 6) else 0xFFFF)
    return bytes(hdr) + bytes(t)


def tls_prefix(stream: bytes) -> int:
    """Length of the cleartext handshake prefix: records up to (not including) the first encrypted or alert record."""
    i = 0
    while i + 5 <= len(stream) and stream[i] in (20, 22):
        i += 5 + struct.unpack(">H", stream[i + 3:i + 5])[0]
    return min(i, len(stream))


def varint(b: bytes, i: int) -> tuple[int, int]:
    n = 1 << (b[i] >> 6)
    v = b[i] & 0x3F
    for k in range(1, n):
        v = (v << 8) | b[i + k]
    return v, i + n


def quic_initials(d: bytes) -> bytes:
    """The Initial packets at the start of a datagram (stops at the first non-Initial)."""
    out, i = b"", 0
    while i < len(d) and d[i] & 0x80 and (d[i] & 0x30) == 0:  # long header, type Initial (v1)
        j = i + 5
        j += 1 + d[j]  # DCID
        j += 1 + d[j]  # SCID
        tok, j = varint(d, j)
        j += tok
        length, j = varint(d, j)
        end = j + length
        if end > len(d):
            break
        out += d[i:end]
        i = end
    return out


def cut(packets, kind: str, server_ip: bytes, start: float, window: float = 1.5):
    """Packets of the one connection to server_ip:443 starting nearest to [start]."""
    proto = 6 if kind == "tcp" else 17
    # Find the client socket: first packet to the server near the start time.
    candidates = []
    for ts, ip in packets:
        if ip[9] != proto or ip[16:20] != server_ip:
            continue
        ihl = (ip[0] & 0x0F) * 4
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
        if dp != 443:
            continue
        if proto == 6 and not (ip[ihl + 13] & 0x02 and not ip[ihl + 13] & 0x10):
            continue  # TCP: the SYN
        if abs(ts - start) <= window:
            candidates.append((abs(ts - start), ts, ip[12:16], sp))
    if not candidates:
        raise SystemExit(f"no {kind} connection to {'.'.join(map(str, server_ip))} near {start}")
    _, t0, client_ip, client_port = min(candidates)

    flow = []
    for ts, ip in packets:
        if ts < t0 or ip[9] != proto:
            continue
        ihl = (ip[0] & 0x0F) * 4
        total = struct.unpack(">H", ip[2:4])[0]
        sp, dp = struct.unpack(">HH", ip[ihl:ihl + 4])
        up = ip[12:16] == client_ip and sp == client_port and ip[16:20] == server_ip and dp == 443
        down = ip[12:16] == server_ip and sp == 443 and ip[16:20] == client_ip and dp == client_port
        if up or down:
            flow.append((ts, up, ip[:total], ihl))

    out = []
    if proto == 6:
        streams = {True: {}, False: {}}
        isn = {}
        for ts, up, ip, ihl in flow:
            tcp = ip[ihl:]
            seq = struct.unpack(">I", tcp[4:8])[0]
            if tcp[13] & 0x02:
                isn[up] = seq + 1
            data = tcp[(tcp[12] >> 4) * 4:]
            if data and up in isn:
                streams[up].setdefault((seq - isn[up]) & 0xFFFFFFFF, data)
        limit = {}
        for d in (True, False):
            buf = bytearray()
            for off in sorted(streams[d]):
                if off <= len(buf):
                    buf += streams[d][off][len(buf) - off:]
            limit[d] = tls_prefix(bytes(buf))
        for ts, up, ip, ihl in flow:
            tcp = ip[ihl:]
            hlen = (tcp[12] >> 4) * 4
            flags = tcp[13]
            seq = struct.unpack(">I", tcp[4:8])[0]
            data = tcp[hlen:]
            if flags & 0x02:
                keep = b""
            elif data and up in isn:
                rel = (seq - isn[up]) & 0xFFFFFFFF
                if rel >= limit[up]:
                    continue
                keep = data[:limit[up] - rel]
            else:
                continue  # pure ACKs, FIN, RST: not needed
            header = bytearray(tcp[:20])  # drop TCP options (timestamps etc.)
            header[12] = 5 << 4
            out.append((ts, up, ip, bytes(header) + keep))
    else:
        first_server = next((ts for ts, up, *_ in flow if not up), None)
        server_done = False
        for ts, up, ip, ihl in flow:
            payload = ip[ihl + 8:]
            if up and (first_server is None or ts <= first_server):
                keep = quic_initials(payload)
            elif not up and not server_done:
                # A post-quantum ServerHello can span several Initial datagrams (and a server may send
                # an ACK-only Initial first): keep them all, up to the first datagram without one.
                keep = quic_initials(payload)
                server_done = not keep
            else:
                continue
            if keep:
                out.append((ts, up, ip, ip[ihl:ihl + 8] + keep))

    result = []
    for ts, up, ip, transport in out:
        src, dst = (ANON_CLIENT, server_ip) if up else (server_ip, ANON_CLIENT)
        result.append((ts - t0, rebuild(ip, src, dst, transport)))
    return result


def write_pcap(path: str, packets) -> None:
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))  # raw IPv4
        for ts, pkt in packets:
            f.write(struct.pack("<IIII", int(ts), int(round((ts % 1) * 1e6)) % 1000000, len(pkt), len(pkt)) + pkt)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("out_dir")
    ap.add_argument("--offset", type=float, required=True, help="capture clock minus export clock, seconds")
    ap.add_argument("specs", nargs="+", help="name:tcp|quic:SERVER_IP:EXPORT_TIMESTAMP_MS")
    args = ap.parse_args(argv)
    packets = list(read_pcap(args.pcap))
    os.makedirs(args.out_dir, exist_ok=True)
    for spec in args.specs:
        name, kind, server, ts_ms = spec.split(":")
        server_ip = bytes(int(x) for x in server.split("."))
        pkts = cut(packets, kind, server_ip, int(ts_ms) / 1000.0 + args.offset)
        path = os.path.join(args.out_dir, name + ".pcap")
        write_pcap(path, pkts)
        print(f"{path}: {len(pkts)} packets, {os.path.getsize(path)} bytes")


if __name__ == "__main__":
    main()
