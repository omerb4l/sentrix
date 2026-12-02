import socket

import pytest

from sentrix.modules import netscan
from sentrix.modules.netscan import TargetError, parse_ports, parse_targets, scan


def test_parse_ports():
    assert parse_ports("22,80,8000-8002") == [22, 80, 8000, 8001, 8002]
    assert parse_ports(" 443 ") == [443]
    for bad in ("0", "70000", "a-b", "", "10-5"):
        with pytest.raises(ValueError):
            parse_ports(bad)


def test_parse_targets():
    assert parse_targets("10.0.0.0/30") == ["10.0.0.1", "10.0.0.2"]
    assert parse_targets("127.0.0.1") == ["127.0.0.1"]
    assert parse_targets("localhost") == ["127.0.0.1"]


def test_parse_targets_errors():
    with pytest.raises(TargetError) as e:
        parse_targets("10.0.0.0/16")
    assert e.value.key == "err.cidr_too_large"
    for bad in ("999.1.1.1", "", "http://x", "no such host .invalid"):
        with pytest.raises(TargetError) as e:
            parse_targets(bad)
        assert e.value.key == "err.invalid_target"


@pytest.fixture
def listener():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    s.listen()
    yield s.getsockname()[1]
    s.close()


def _closed_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_connect_scan_finds_open_port(listener):
    closed = _closed_port()
    calls = []
    result = scan(["127.0.0.1"], [listener, closed], scan_type="connect", progress=lambda d, t: calls.append((d, t)))
    ports = [f.params["port"] for f in result.findings]
    assert ports == [listener]
    assert result.scan_type == "connect"
    assert calls[-1] == (2, 2)


def test_syn_without_root_falls_back(monkeypatch, listener):
    monkeypatch.setattr(netscan, "is_root", lambda: False)
    result = scan(["127.0.0.1"], [listener], scan_type="syn")
    assert result.scan_type == "connect"
    assert "scan.need_root" in result.warnings
    assert len(result.findings) == 1


def test_risky_port_severity():
    f = netscan._finding("10.0.0.1", 23, "tcp", "")
    assert f.key == "scan.risky_port" and f.severity.value == "high"
    f = netscan._finding("10.0.0.1", 59999, "tcp", "")
    assert f.key == "scan.port_open" and f.params["service"] == "unknown"


def test_raw_scan_failure_falls_back(monkeypatch, listener):
    monkeypatch.setattr(netscan, "is_root", lambda: True)

    def boom(*a, **k):
        raise OSError("bpf unavailable")

    monkeypatch.setattr(netscan, "_raw_scan", boom)
    result = scan(["127.0.0.1"], [listener], scan_type="syn")
    assert result.scan_type == "connect"
    assert "scan.raw_failed" in result.warnings
    assert len(result.findings) == 1


def test_stop_event_cancels_and_submission_is_bounded(monkeypatch):
    import threading
    import time as _time

    calls = []

    def slow(host, port, timeout):
        calls.append(port)
        _time.sleep(0.05)
        return False, ""

    monkeypatch.setattr(netscan, "_connect_one", slow)
    stop = threading.Event()

    def progress(done, total):
        if done >= 20:
            stop.set()

    t0 = _time.monotonic()
    scan(["127.0.0.1"], list(range(1, 5001)), "connect", threads=10, progress=progress, stop=stop)
    assert _time.monotonic() - t0 < 3
    assert len(calls) <= 20 + 10 * 4 + 10


def test_raw_scan_no_answer_on_loopback_falls_back(monkeypatch, listener):
    monkeypatch.setattr(netscan, "is_root", lambda: True)
    monkeypatch.setattr(netscan, "_raw_scan", lambda *a, **k: [])
    result = scan(["127.0.0.1"], [listener], scan_type="syn")
    assert result.scan_type == "connect"
    assert "scan.raw_no_answer" in result.warnings
    assert len(result.findings) == 1


def _bpf_buffer(frames: int) -> bytes:
    """Build a BPF read buffer holding `frames` tiny loopback frames, as macOS returns during a big SYN scan."""
    bpf = pytest.importorskip("scapy.arch.bpf.supersocket")
    payload = b"\x02\x00\x00\x00" + b"E" * 40  # loopback header + 40-byte IPv4/TCP
    out = b""
    for i in range(frames):
        hdr = bpf.bpf_hdr()
        hdr.bh_caplen = hdr.bh_datalen = len(payload)
        hdr.bh_hdrlen = bpf._bpf_hdr_len
        chunk = bytes(hdr) + payload
        end = bpf.L2bpfListenSocket.bpf_align(hdr.bh_hdrlen, hdr.bh_caplen)
        out += chunk + b"\x00" * (end - len(chunk))
    return out


def test_bpf_extract_frames_handles_thousands_of_frames():
    bpf = pytest.importorskip("scapy.arch.bpf.supersocket")
    netscan.patch_scapy_bpf()
    sock = bpf.L2bpfListenSocket.__new__(bpf.L2bpfListenSocket)
    sock.received_frames = []
    sock.guessed_cls = None
    sock.closed, sock.bpf_fd = True, -1
    sock.extract_frames(_bpf_buffer(5000))
    assert len(sock.received_frames) == 5000
    assert sock.received_frames[-1][1].startswith(b"\x02\x00\x00\x00E")


# ---- version / OS / vulnerability enrichment ----
import json as _json
from pathlib import Path as _Path

from sentrix.modules.vulns import VulnDB

_FIX = _Path(__file__).parent / "fixtures"


def _banner_server(banner: bytes):
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)

    def serve():
        while True:
            try:
                conn, _ = srv.accept()
            except OSError:
                return
            try:
                conn.sendall(banner)
            except OSError:
                pass
            conn.close()

    import threading as _t

    _t.Thread(target=serve, daemon=True).start()
    return srv


class _Fetch:
    def __init__(self, fail=False):
        self.calls, self.fail = [], fail

    def __call__(self, url, params, headers=None):
        self.calls.append(url)
        if self.fail:
            import requests

            raise requests.ConnectionError("offline")
        name = "kev.json" if "known_exploited" in url else "nvd_openssh.json"
        return _json.loads((_FIX / name).read_text())


UBUNTU_SSH = b"SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13\r\n"


@pytest.fixture
def ssh_server():
    srv = _banner_server(UBUNTU_SSH)
    yield srv.getsockname()[1]
    srv.close()


def test_scan_reports_version_and_os(ssh_server):
    r = scan(["127.0.0.1"], [ssh_server], "connect")
    port = [f for f in r.findings if f.key in ("scan.port_open", "scan.risky_port")][0]
    assert port.params["version"] == " · OpenSSH 6.6.1p1"
    os_f = [f for f in r.findings if f.key == "scan.os_guess"]
    assert os_f and "Ubuntu" in os_f[0].params["label"]


def test_scan_vulns_adds_critical_finding(ssh_server, tmp_path):
    fetch = _Fetch()
    r = scan(["127.0.0.1"], [ssh_server], "connect", vulns=True, vulndb=VulnDB(fetch=fetch, cache_dir=tmp_path, sleep=lambda s: None))
    v = [f for f in r.findings if f.key == "scan.vulnerable_version"]
    assert len(v) == 1 and v[0].severity.value == "critical"
    assert v[0].params["port"] == ssh_server


def test_scan_vulns_offline_warns_and_keeps_ports(ssh_server, tmp_path):
    r = scan(["127.0.0.1"], [ssh_server], "connect", vulns=True, vulndb=VulnDB(fetch=_Fetch(fail=True), cache_dir=tmp_path, sleep=lambda s: None))
    assert "scan.vulns_unavailable" in r.warnings
    assert any(f.params.get("port") == ssh_server for f in r.findings)


def test_same_version_on_two_ports_queries_once(tmp_path):
    a, b = _banner_server(UBUNTU_SSH), _banner_server(UBUNTU_SSH)
    try:
        fetch = _Fetch()
        r = scan(
            ["127.0.0.1"],
            [a.getsockname()[1], b.getsockname()[1]],
            "connect",
            vulns=True,
            vulndb=VulnDB(fetch=fetch, cache_dir=tmp_path, sleep=lambda s: None),
        )
        assert len([u for u in fetch.calls if "nvd.nist.gov" in u]) == 1
        assert len([f for f in r.findings if f.key == "scan.vulnerable_version"]) == 2
    finally:
        a.close()
        b.close()


def test_vulns_off_never_fetches(ssh_server, tmp_path):
    fetch = _Fetch()
    scan(["127.0.0.1"], [ssh_server], "connect", vulndb=VulnDB(fetch=fetch, cache_dir=tmp_path, sleep=lambda s: None))
    assert fetch.calls == []


def test_no_hints_no_os_guess(listener):
    r = scan(["127.0.0.1"], [listener], "connect")
    assert not [f for f in r.findings if f.key == "scan.os_guess"]


MYSQL_GREETING = b"J\x00\x00\x00\n5.7.33-log\x00\x08\x00\x00\x00" + b"x" * 70 + b"\x00mysql_native_password\x00"


def test_long_mysql_greeting_gets_version():
    srv = _banner_server(MYSQL_GREETING)
    try:
        r = scan(["127.0.0.1"], [srv.getsockname()[1]], "connect")
        port = [f for f in r.findings if f.params.get("port") == srv.getsockname()[1]][0]
        assert port.params["version"] == " · MySQL 5.7.33"
        assert len(port.params["banner"]) <= len("Banner: ") + 60
    finally:
        srv.close()


def test_offline_still_uses_cached_results(tmp_path):
    a = _banner_server(b"SSH-2.0-dropbear_2019.78\r\n")
    b = _banner_server(UBUNTU_SSH)
    try:
        VulnDB(fetch=_Fetch(), cache_dir=tmp_path, sleep=lambda s: None).lookup("cpe:2.3:a:openbsd:openssh:6.6.1:p1")
        r = scan(
            ["127.0.0.1"],
            [a.getsockname()[1], b.getsockname()[1]],
            "connect",
            vulns=True,
            vulndb=VulnDB(fetch=_Fetch(fail=True), cache_dir=tmp_path, sleep=lambda s: None),
        )
        assert "scan.vulns_unavailable" in r.warnings
        assert [f.params["port"] for f in r.findings if f.key == "scan.vulnerable_version"] == [b.getsockname()[1]]
    finally:
        a.close()
        b.close()


def test_reply_ttl_only_from_target_tcp():
    sc = pytest.importorskip("scapy.all")
    assert netscan._reply_ttl("10.0.0.5", sc.IP(src="10.0.0.5", ttl=63) / sc.TCP(flags="SA")) == 63
    assert netscan._reply_ttl("10.0.0.5", sc.IP(src="10.0.0.254", ttl=255) / sc.ICMP()) is None
    assert netscan._reply_ttl("10.0.0.5", sc.IP(src="10.0.0.254", ttl=255) / sc.TCP(flags="RA")) is None


def test_banner_pass_is_capped_and_stoppable(monkeypatch):
    import threading as _t

    from sentrix.report import Finding as _F
    from sentrix.report import Severity as _S

    calls = []
    monkeypatch.setattr(netscan, "grab_banner", lambda h, p, timeout=1.0: calls.append(p) or "")
    fs = [_F(_S.INFO, "scan.port_open", "10.0.0.1", {"port": p, "proto": "tcp", "raw_banner": "", "banner": "", "version": ""}) for p in range(1, 501)]
    netscan._enrich(fs, {}, [], False, None, None)
    assert len(calls) <= netscan.MAX_BANNER_GRABS
    calls.clear()
    stop = _t.Event()
    stop.set()
    netscan._enrich(fs, {}, [], False, None, stop)
    assert calls == []


def test_binary_banner_is_not_shown_as_garbage():
    assert netscan._clean_banner(b"\x80\xff\x01\xfe\x90\x8a\xa0abc\xc3\x28") == ""
    assert netscan._clean_banner(b"SSH-2.0-OpenSSH_9.0\r\n") == "SSH-2.0-OpenSSH_9.0"
    assert "�" not in netscan._clean_banner(b"hello \xff world")
