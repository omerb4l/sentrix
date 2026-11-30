import json
from pathlib import Path

import pytest
import requests

from sentrix.modules.fingerprint import ServiceVersion
from sentrix.modules.vulns import VulnDB, VulnLookupError, VulnReport, severity_for, vuln_finding

FIX = Path(__file__).parent / "fixtures"
NVD = json.loads((FIX / "nvd_openssh.json").read_text())
KEV = json.loads((FIX / "kev.json").read_text())
CPE = "cpe:2.3:a:openbsd:openssh:6.6.1:p1"


class Fetch:
    def __init__(self, fail=False):
        self.calls = []
        self.fail = fail

    def __call__(self, url, params, headers=None):
        self.calls.append((url, dict(params or {}), dict(headers or {})))
        if self.fail:
            raise requests.Timeout("slow")
        return KEV if "known_exploited" in url else NVD


@pytest.fixture
def db(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    sleeps = []
    fetch = Fetch()
    d = VulnDB(fetch=fetch, cache_dir=tmp_path, sleep=sleeps.append)
    d.test_fetch, d.test_sleeps = fetch, sleeps
    return d


def test_lookup_parses_scores_and_kev(db):
    r = db.lookup(CPE)
    assert [c for c, _ in r.cves] == ["CVE-2016-1908", "CVE-2015-6563", "CVE-2007-2768"]
    assert r.max_score == 9.8
    assert dict(r.cves)["CVE-2007-2768"] == 4.3  # v2-only score used
    assert r.kev == ["CVE-2016-1908"]


def test_query_sends_only_the_product_cpe(db):
    db.lookup(CPE)
    nvd = [c for c in db.test_fetch.calls if "nvd.nist.gov" in c[0]]
    assert nvd[0][1]["cpeName"] == CPE + ":*:*:*:*:*:*"
    assert set(nvd[0][1]) <= {"cpeName", "resultsPerPage"}


def test_cache_hit_avoids_network(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    VulnDB(fetch=Fetch(), cache_dir=tmp_path, sleep=lambda s: None).lookup(CPE)
    offline = Fetch(fail=True)
    r = VulnDB(fetch=offline, cache_dir=tmp_path, sleep=lambda s: None).lookup(CPE)
    assert r.max_score == 9.8 and offline.calls == []


def test_corrupt_cache_is_refetched(tmp_path, monkeypatch):
    monkeypatch.delenv("NVD_API_KEY", raising=False)
    VulnDB(fetch=Fetch(), cache_dir=tmp_path, sleep=lambda s: None).lookup(CPE)
    for f in tmp_path.glob("*.json"):
        f.write_text("{not json")
    fetch = Fetch()
    assert VulnDB(fetch=fetch, cache_dir=tmp_path, sleep=lambda s: None).lookup(CPE).max_score == 9.8
    assert fetch.calls


def test_network_failure_raises_lookup_error(tmp_path):
    with pytest.raises(VulnLookupError):
        VulnDB(fetch=Fetch(fail=True), cache_dir=tmp_path, sleep=lambda s: None).lookup(CPE)


def test_rate_limit_spacing(db):
    db.lookup(CPE)
    db.lookup("cpe:2.3:a:apache:http_server:2.4.29")
    assert db.test_sleeps and max(db.test_sleeps) >= 5.9  # 6 s minus time already elapsed


def test_api_key_header_and_short_spacing(tmp_path, monkeypatch):
    monkeypatch.setenv("NVD_API_KEY", "k123")
    sleeps, fetch = [], Fetch()
    d = VulnDB(fetch=fetch, cache_dir=tmp_path, sleep=sleeps.append)
    d.lookup(CPE)
    d.lookup("cpe:2.3:a:apache:http_server:2.4.29")
    nvd = [c for c in fetch.calls if "nvd.nist.gov" in c[0]]
    assert nvd[0][2].get("apiKey") == "k123"
    assert sleeps and max(sleeps) < 1


@pytest.mark.parametrize(
    "score,kev,expected",
    [(9.0, [], "critical"), (8.9, [], "high"), (7.0, [], "high"), (4.0, [], "medium"), (3.9, [], "low"), (2.0, ["CVE-1"], "critical")],
)
def test_severity(score, kev, expected):
    assert severity_for(VulnReport("c", [("CVE-1", score)], kev)).value == expected


def test_vuln_finding():
    sv = ServiceVersion("OpenSSH", "6.6.1p1", CPE, "Ubuntu")
    f = vuln_finding("10.0.0.1", 22, "tcp", sv, VulnReport(CPE, [("CVE-A", 9.8), ("CVE-B", 5.0)], ["CVE-A"]))
    assert f.key == "scan.vulnerable_version" and f.severity.value == "critical"
    assert f.params["product"] == "OpenSSH 6.6.1p1" and f.params["count"] == 2
    assert "CVE-A (9.8)" in f.params["top"] and f.params["kev"] == "CVE-A"
    assert vuln_finding("h", 22, "tcp", sv, VulnReport(CPE, [], [])) is None
