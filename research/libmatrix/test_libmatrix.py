"""Tests for the libmatrix tools: the mirror's ClientHello parsing (against OpenSSL s_client with
known groups), and the runner's labelling and result parsing.

  cd research && python -m pytest libmatrix
"""
import json
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import run_matrix  # noqa: E402

OPENSSL = shutil.which("openssl", path="/opt/homebrew/bin") or shutil.which("openssl")


def _openssl_has_mlkem():
    if not OPENSSL:
        return False
    out = subprocess.run([OPENSSL, "list", "-kem-algorithms"], capture_output=True, text=True).stdout
    return "ML-KEM" in out or "MLKEM" in out


needs_mirror = pytest.mark.skipif(
    not _openssl_has_mlkem() or not (HERE / "server/certs/server.pem").exists(),
    reason="needs OpenSSL 3.5+ and `make -C server tls_mirror certs`")


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def mirror(tmp_path):
    subprocess.run(["make", "-C", str(HERE / "server"), "tls_mirror"], check=True, capture_output=True)
    port = _free_port()
    log = tmp_path / "m.jsonl"

    def start(groups):
        p = subprocess.Popen([str(HERE / "server/tls_mirror"), "--cert", str(HERE / "server/certs/server.pem"),
                              "--key", str(HERE / "server/certs/server.key"), "--port", str(port),
                              "--groups", groups, "--log", str(log)], stderr=subprocess.PIPE, text=True)
        p.stderr.readline()
        procs.append(p)
        return port, log

    procs = []
    yield start
    for p in procs:
        p.terminate()
        p.wait(timeout=10)


def _connect(port, groups, extra=()):
    r = subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-CAfile",
                        str(HERE / "server/certs/ca.pem"), "-groups", groups, "-quiet", *extra],
                       input="GET /t?run=x HTTP/1.1\r\nHost: t\r\nUser-Agent: pytest\r\n\r\n",
                       capture_output=True, text=True, timeout=20)
    body = r.stdout.strip().splitlines()[-1]
    return json.loads(body)


@needs_mirror
def test_mirror_reports_offered_shares_and_selected_hybrid(mirror):
    port, log = mirror("X25519MLKEM768:X25519")
    d = _connect(port, "X25519MLKEM768:X25519")
    assert d["offered_groups"] == ["0x11ec", "0x001d"]
    assert d["key_share_groups"] == ["0x11ec"]  # s_client sends a share for the first group only
    assert d["selected_group"] == "0x11ec" and d["selected_group_name"] == "X25519MLKEM768"
    assert d["tls_version"] == "TLS1.3" and d["hello_retry"] is False
    assert d["request_line"].startswith("GET /t?run=x") and d["user_agent"] == "pytest"
    assert json.loads(log.read_text().splitlines()[-1])["conn_id"] == d["conn_id"]


@needs_mirror
def test_one_tuple_picks_from_key_shares_without_retry(mirror):
    port, _ = mirror("X25519MLKEM768:X25519")
    d = _connect(port, "X25519:X25519MLKEM768")
    assert d["offered_groups"] == ["0x001d", "0x11ec"] and d["key_share_groups"] == ["0x001d"]
    assert d["selected_group"] == "0x001d" and d["hello_retry"] is False


@needs_mirror
def test_preference_tuple_forces_hello_retry_request(mirror):
    port, _ = mirror("X25519MLKEM768/X25519:secp256r1")
    d = _connect(port, "X25519:X25519MLKEM768")
    assert d["hello_retry"] is True
    assert d["key_share_groups"] == ["0x001d"] and d["retry_key_share_groups"] == ["0x11ec"]
    assert d["selected_group"] == "0x11ec"


@needs_mirror
def test_tls12_client_is_recorded(mirror):
    port, _ = mirror("X25519MLKEM768:X25519")
    d = _connect(port, "X25519:secp256r1", extra=("-tls1_2",))
    assert d["tls_version"] == "TLS1.2" and d["supported_versions"] == []
    assert d["selected_group"] == "0x001d"


@needs_mirror
def test_no_shared_group_still_logs_the_client_hello(mirror):
    port, log = mirror("X25519MLKEM768:X25519")
    subprocess.run([OPENSSL, "s_client", "-connect", f"127.0.0.1:{port}", "-groups", "secp384r1", "-quiet"],
                   input="", capture_output=True, text=True, timeout=20)
    time.sleep(0.5)
    d = json.loads(log.read_text().splitlines()[-1])
    assert d["client_hello_seen"] and not d["handshake_ok"]
    assert d["offered_groups"] == ["0x0018"] and d["selected_group"] == ""


# ------------------------------------------------------------------ runner helpers

def test_label_follows_the_claude_md_rule():
    assert run_matrix.label([0x11EC, 0x001D], 0x11EC, True) == "PQ_PROTECTED"
    assert run_matrix.label([0x11EC, 0x001D], 0x001D, True) == "PQ_CAPABLE_NOT_USED"
    assert run_matrix.label([0x001D, 0x0017], 0x001D, True) == "CLASSICAL_ONLY"
    assert run_matrix.label([0x001D], None, False) == "UNKNOWN"


def test_hexes_drops_grease():
    assert run_matrix.hexes(["0x4a4a", "0x11ec", "0xfafa", "0x001d"]) == [0x11EC, 0x001D]


def test_parse_result_reassembles_chunks_and_ignores_other_runs():
    payload = json.dumps({"run": "r1", "ok": True, "x": "a" * 50})
    a, b = payload[:30], payload[30:]
    log = "\n".join([
        "LIBMATRIX-CHUNK r0 1/1 {\"run\":\"r0\"}",
        f"LIBMATRIX-CHUNK r1 2/2 {b}",
        "unrelated line",
        f"LIBMATRIX-CHUNK r1 1/2 {a}",
    ])
    assert run_matrix.parse_result(log, "r1")["x"] == "a" * 50
    assert run_matrix.parse_result('LIBMATRIX {"run":"k","ok":false}', "k") == {"run": "k", "ok": False}
    assert run_matrix.parse_result("LIBMATRIX-CHUNK r1 1/2 {", "r1") is None


def test_row_attribution_prefers_the_runs_own_request():
    result = {"run": "R", "ok": True, "library": "L", "library_version": "1", "device": {"sdk_int": 37}, "mirror": None}
    mine = {"conn_id": 7, "client_hello_seen": True, "handshake_ok": True, "request_line": "GET /m?run=R HTTP/1.1",
            "offered_groups": ["0x11ec", "0x001d"], "key_share_groups": ["0x11ec"], "selected_group": "0x11ec",
            "selected_group_name": "X25519MLKEM768", "hello_retry": False, "tls_version": "TLS1.3"}
    other = dict(mine, conn_id=8, request_line="GET /favicon.ico HTTP/1.1", selected_group="0x001d")
    row = run_matrix.row_for("api37", "Android 17", "okhttp", "default", result, [mine, other])
    assert row["label"] == "PQ_PROTECTED" and row["conn_ids"] == "7"
    none = run_matrix.row_for("api37", "Android 17", "okhttp", "default", dict(result, ok=False, error="x"), [])
    assert none["label"] == "NO_CONNECTION"
    no_hello = run_matrix.row_for("api37", "Android 17", "okhttp", "default", dict(result, ok=False),
                                  [{"conn_id": 9, "client_hello_seen": False, "request_line": ""}])
    assert no_hello["label"] == "NO_CLIENT_HELLO"
