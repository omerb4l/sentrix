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
