import struct

import pytest

import validate_pcap as v


def u16(x): return struct.pack(">H", x)


def ext(t, data): return u16(t) + u16(len(data)) + data


def client_hello(sni, groups, shares, ech=True):
    sni_b = sni.encode()
    exts = ext(0, u16(len(sni_b) + 3) + b"\x00" + u16(len(sni_b)) + sni_b)
    exts += ext(10, u16(2 * len(groups)) + b"".join(u16(g) for g in groups))
    ks = b"".join(u16(g) + u16(n) + b"\x11" * n for g, n in shares)
    exts += ext(51, u16(len(ks)) + ks)
    exts += ext(43, b"\x02\x03\x04")
    if ech:
        exts += ext(0xFE0D, b"\x00" * 8)
    body = u16(0x0303) + b"\x00" * 32 + b"\x20" + b"\x01" * 32 + u16(2) + u16(0x1301) + b"\x01\x00" + u16(len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def server_hello(group, hrr=False, key_len=32):
    rnd = v.HRR_RANDOM if hrr else b"\x22" * 32
    ks = u16(group) if hrr else u16(group) + u16(key_len) + b"\x33" * key_len
    exts = ext(43, u16(0x0304)) + ext(51, ks)
    body = u16(0x0303) + rnd + b"\x20" + b"\x01" * 32 + u16(0x1301) + b"\x00" + u16(len(exts)) + exts
    return b"\x02" + len(body).to_bytes(3, "big") + body


def record(msg): return b"\x16\x03\x01" + u16(len(msg)) + msg


def ip_tcp(src, dst, sp, dp, seq, flags, payload=b""):
    tcp = struct.pack(">HHIIBBHHH", sp, dp, seq, 0, 5 << 4, flags, 65535, 0, 0) + payload
    hdr = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0, bytes(src), bytes(dst))
    return hdr + tcp


class Pcap:
    def __init__(self):
        self.out = bytearray(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 101))  # raw IP

    def add(self, ts, pkt):
        self.out += struct.pack("<IIII", int(ts), int((ts % 1) * 1e6), len(pkt), len(pkt)) + pkt


CLIENT, PQ, CLASSIC, HRR_SERVER = [10, 0, 0, 2], [1, 1, 1, 1], [2, 2, 2, 2], [3, 3, 3, 3]


def conn(p, ts, sport, server, up, down, chunks=None, shuffle=False):
    p.add(ts, ip_tcp(CLIENT, server, sport, 443, 999, 0x02))
    seq = 1000
    pieces = []
    for c in (chunks or [len(up)]):
        pieces.append((seq, up[:c]))
        seq += c
        up = up[c:]
    if up:
        pieces.append((seq, up))
    order = list(reversed(pieces)) + pieces[:1] if shuffle else pieces  # out of order plus a retransmission
    for s, data in order:
        p.add(ts + 0.01, ip_tcp(CLIENT, server, sport, 443, s, 0x18, data))
    p.add(ts + 0.05, ip_tcp(server, CLIENT, 443, sport, 4999, 0x12))
    p.add(ts + 0.06, ip_tcp(server, CLIENT, 443, sport, 5000, 0x18, down))


@pytest.fixture
def files(tmp_path):
    p = Pcap()
    pq_ch = record(client_hello("pq.example", [0x11EC, 0x001D], [(0x11EC, 1216), (0x001D, 32)]))
    conn(p, 100.0, 40001, PQ, pq_ch, record(server_hello(0x11EC, key_len=1120)), chunks=[517, 400], shuffle=True)
    conn(p, 101.0, 40002, CLASSIC, record(client_hello("old.example", [0x001D, 0x0017], [(0x001D, 32)], ech=False)),
         record(server_hello(0x001D)))
    conn(p, 102.0, 40003, HRR_SERVER, record(client_hello("hrr.example", [0x11EC, 0x001D, 0x0018], [(0x11EC, 1216)])),
         record(server_hello(0x0018, hrr=True)) + b"\x14\x03\x03\x00\x01\x01" + record(server_hello(0x0018, key_len=97)))
    pcap = tmp_path / "c.pcap"
    pcap.write_bytes(bytes(p.out))
    header = "timestamp_utc,timestamp_ms,app_package,host,host_source,dst_ip,dst_port,transport,tls_version,offered_groups,selected_group,hello_retry,retry_requested_group,ech,ech_kind,handshake_state,pq_label,legacy_draft,unknown_reason"
    rows = [
        "t,100000,a,pq.example,sni,1.1.1.1,443,tcp,TLS1.3,0x11ec;0x001d,0x11ec,false,,true,unverified,COMPLETE,PQ_PROTECTED,false,",
        "t,101200,a,old.example,sni,2.2.2.2,443,tcp,TLS1.3,0x001d;0x0017,0x001d,false,,false,none,COMPLETE,CLASSICAL_ONLY,,",
        "t,102000,a,hrr.example,sni,3.3.3.3,443,tcp,TLS1.3,0x11ec;0x001d;0x0018,0x0018,true,0x0018,true,unverified,COMPLETE,PQ_CAPABLE_NOT_USED,,",
    ]
    export = tmp_path / "e.csv"
    export.write_text(header + "\n" + "\n".join(rows) + "\n")
    return str(pcap), str(export), rows, header


def test_reassembles_split_out_of_order_pq_hello(files):
    pcap, *_ = files
    by_sni = {a["sni"]: a for a in (v.analyse(c) for c in v.tcp_connections(pcap))}
    pq = by_sni["pq.example"]
    assert pq["offered"] == [0x11EC, 0x001D]
    assert pq["selected"] == 0x11EC
    assert v.expected_label(pq) == "PQ_PROTECTED"


def test_hello_retry_request_is_not_the_selected_group(files):
    pcap, *_ = files
    hrr = next(a for a in (v.analyse(c) for c in v.tcp_connections(pcap)) if a["sni"] == "hrr.example")
    assert hrr["hrr_group"] == 0x0018
    assert hrr["selected"] == 0x0018
    assert v.expected_label(hrr) == "PQ_CAPABLE_NOT_USED"


def test_all_rows_agree(files):
    pcap, export, *_ = files
    assert v.main([pcap, export]) == 0


def test_a_wrong_label_is_reported(files, tmp_path):
    pcap, _, rows, header = files
    bad = tmp_path / "bad.csv"
    bad.write_text(header + "\n" + rows[0].replace("0x11ec,false,,true,unverified,COMPLETE,PQ_PROTECTED", "0x001d,false,,true,unverified,COMPLETE,PQ_PROTECTED") + "\n")
    assert v.main([pcap, str(bad)]) == 1


def test_clock_offset_is_estimated(files, tmp_path):
    pcap, _, rows, header = files
    shifted = tmp_path / "shifted.csv"
    # The export's clock runs 7 s behind the capture's.
    out = []
    for r in rows:
        cells = r.split(",")
        cells[1] = str(int(cells[1]) - 7000)
        out.append(",".join(cells))
    shifted.write_text(header + "\n" + "\n".join(out) + "\n")
    results, _, offset = v.match(pcap, str(shifted), 3.0)
    assert abs(offset - 7.0) < 0.2
    assert all(a is not None for _, a in results)
    assert v.main([pcap, str(shifted)]) == 0


def test_cut_fixture_keeps_only_the_anonymised_handshake(files, tmp_path):
    import cut_fixtures
    pcap, *_ = files
    # Add application data after the PQ handshake; it must not survive the cut.
    p = Pcap()
    p.out = bytearray(open(pcap, "rb").read())
    hello_len = len(record(client_hello("pq.example", [0x11EC, 0x001D], [(0x11EC, 1216), (0x001D, 32)])))
    p.add(100.2, ip_tcp(CLIENT, PQ, 40001, 443, 1000 + hello_len, 0x18, b"\x17\x03\x03\x00\x06secret"))
    src = tmp_path / "with-data.pcap"
    src.write_bytes(bytes(p.out))
    out = tmp_path / "out"
    cut_fixtures.main([str(src), str(out), "--offset", "0", "pq:tcp:1.1.1.1:100000"])
    fixture = out / "pq.pcap"
    raw = fixture.read_bytes()
    assert b"secret" not in raw
    addresses = set()
    for _, ip in v.read_pcap(str(fixture)):
        addresses |= {bytes(ip[12:16]), bytes(ip[16:20])}
    assert addresses == {bytes([192, 0, 2, 1]), bytes(PQ)}
    a = v.analyse(v.tcp_connections(str(fixture))[0])
    assert a["sni"] == "pq.example" and a["selected"] == 0x11EC
