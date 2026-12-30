import os
import shutil

import pytest

import validate_tshark as t

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "..", "app", "src", "test", "resources", "pcap")
CHROME = {0x11EC, 0x001D, 0x0017, 0x0018}
CLASSICAL = {0x001D, 0x0017, 0x0018}

pytestmark = pytest.mark.skipif(shutil.which("tshark") is None, reason="tshark not installed")


@pytest.mark.parametrize("name, transport, sni, offered, hrr_group, selected, label", [
    ("tls-pq-split", "tcp", "www.kernel.org", CHROME, None, 0x11EC, "PQ_PROTECTED"),
    ("tls-capable-not-used", "tcp", "lwn.net", CHROME, None, 0x001D, "PQ_CAPABLE_NOT_USED"),
    ("tls-classical-only", "tcp", "play.googleapis.com", CLASSICAL, None, 0x001D, "CLASSICAL_ONLY"),
    ("tls-hrr", "tcp", "westeurope-5.in.applicationinsights.azure.com", CHROME, 0x0018, 0x0018, "PQ_CAPABLE_NOT_USED"),
    ("quic-pq", "quic", "www.google.com", CHROME, None, 0x11EC, "PQ_PROTECTED"),
    ("quic-classical", "quic", "youtubei.googleapis.com", CLASSICAL, None, 0x001D, "CLASSICAL_ONLY"),
])
def test_tshark_labels_the_real_fixtures(name, transport, sni, offered, hrr_group, selected, label):
    hs = t.handshakes(os.path.join(FIXTURES, name + ".pcap"))
    assert len(hs) == 1
    h = hs[0]
    assert (h.transport, h.sni, set(h.offered)) == (transport, sni, offered)
    assert h.hrr == (hrr_group is not None) and h.hrr_group == hrr_group
    assert h.selected == selected
    assert h.label() == label
