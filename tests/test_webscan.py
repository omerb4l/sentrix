import pytest

from sentrix.demo_server import start_demo_server_thread
from sentrix.modules.webscan import normalize_url, scan_web


@pytest.fixture(scope="module")
def base():
    server = start_demo_server_thread(0)
    yield f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()


def keys(fs):
    return [f.key for f in fs]


def test_root_findings(base):
    fs = scan_web(base)
    missing = {f.params["header"] for f in fs if f.key == "web.missing_header"}
    assert missing == {
        "Content-Security-Policy",
        "Strict-Transport-Security",
        "X-Frame-Options",
        "X-Content-Type-Options",
        "Referrer-Policy",
    }
    assert "web.server_disclosure" in keys(fs)
    assert "web.no_https" in keys(fs)
    flags = {f.params["flag"] for f in fs if f.key == "web.cookie_flag"}
    assert "HttpOnly" in flags
    paths = {f.params["path"] for f in fs if f.key == "web.sensitive_path"}
    assert "/.env" in paths and "/admin" in paths
    assert "/.git/HEAD" not in paths


def test_xss_probe(base):
    assert "web.xss_reflected" in keys(scan_web(base + "/search?q=x"))


def test_sqli_probe(base):
    assert "web.sqli_error" in keys(scan_web(base + "/item?id=1"))


def test_no_probe(base):
    ks = keys(scan_web(base + "/search?q=x", probe=False))
    assert "web.xss_reflected" not in ks and "web.sqli_error" not in ks


def test_normalize_url():
    assert normalize_url("127.0.0.1:8000") == "http://127.0.0.1:8000"
    assert normalize_url(" https://a.b/c ") == "https://a.b/c"
    for bad in ("", "   ", "ftp://x", "http://"):
        with pytest.raises(ValueError):
            normalize_url(bad)


def test_unreachable():
    fs = scan_web("http://127.0.0.1:1", timeout=1)
    assert keys(fs) == ["web.unreachable"]


def test_root_scan_follows_links_to_probe(base):
    ks = keys(scan_web(base))
    assert "web.xss_reflected" in ks and "web.sqli_error" in ks


def test_same_param_on_same_page_reported_once(base):
    xss = [f for f in scan_web(base) if f.key == "web.xss_reflected"]
    assert len(xss) == 1
    assert xss[0].params["param"] == "q"
