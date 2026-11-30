"""Known-vulnerability lookup for detected service versions.

Sources: NVD CVE API 2.0 (matched by CPE, so version ranges count) and the
CISA Known Exploited Vulnerabilities catalogue. Only the product CPE leaves
the machine, never a target address. Results are cached on disk."""

from __future__ import annotations

import hashlib
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from sentrix.modules.fingerprint import ServiceVersion
from sentrix.report import Finding, Severity

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_TTL = 7 * 86400
KEV_TTL = 86400
SPACING_NO_KEY = 6.0
SPACING_WITH_KEY = 0.7

Fetch = Callable[..., dict[str, Any]]


class VulnLookupError(Exception):
    pass


@dataclass
class VulnReport:
    cpe: str
    cves: list[tuple[str, float]]
    kev: list[str]

    @property
    def max_score(self) -> float:
        return max((s for _, s in self.cves), default=0.0)


def _default_fetch(url: str, params: dict[str, Any], headers: dict[str, str] | None = None) -> dict[str, Any]:
    resp = requests.get(url, params=params, headers=headers or {}, timeout=20)
    if resp.status_code == 404:  # CPE unknown to NVD: nothing recorded for it
        return {"vulnerabilities": []}
    resp.raise_for_status()
    return resp.json()


def _score(cve: dict[str, Any]) -> float:
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            return float(metrics[key][0]["cvssData"]["baseScore"])
    return 0.0


def _full_cpe(cpe: str) -> str:
    parts = cpe.split(":")
    return ":".join(parts + ["*"] * (13 - len(parts)))


class VulnDB:
    def __init__(
        self,
        fetch: Fetch | None = None,
        cache_dir: Path | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self.fetch = fetch or _default_fetch
        base = os.environ.get("SENTRIX_CACHE_DIR")
        self.cache_dir = Path(cache_dir or base or Path.home() / ".cache" / "sentrix")
        self.sleep = sleep
        self.api_key = os.environ.get("NVD_API_KEY")
        self._last_nvd: float | None = None
        self._kev: set[str] | None = None
        self.kev_unavailable = False

    # ---- cache ----
    def _read(self, name: str, ttl: float | None) -> Any:
        """Cached value, or None. ttl=None accepts stale entries."""
        try:
            data = json.loads((self.cache_dir / name).read_text())
            if ttl is None or time.time() - float(data["ts"]) < ttl:
                return data["value"]
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            pass
        return None

    @staticmethod
    def _as_cves(value: Any) -> list[tuple[str, float]] | None:
        try:
            return [(str(c), float(s)) for c, s in value]
        except (TypeError, ValueError):
            return None

    def _nvd_name(self, cpe: str) -> str:
        return "nvd-" + hashlib.sha1(cpe.encode()).hexdigest() + ".json"

    def _write(self, name: str, value: Any) -> None:
        try:
            self.cache_dir.mkdir(parents=True, exist_ok=True)
            (self.cache_dir / name).write_text(json.dumps({"ts": time.time(), "value": value}))
        except OSError:
            pass

    # ---- sources ----
    def _call(self, url: str, params: dict[str, Any], headers: dict[str, str] | None = None) -> dict[str, Any]:
        try:
            return self.fetch(url, params, headers)
        except (requests.RequestException, ValueError, OSError) as exc:
            raise VulnLookupError(str(exc) or type(exc).__name__) from exc

    def _kev_ids(self) -> set[str]:
        if self._kev is None:
            cached = self._read("kev.json", KEV_TTL)
            if cached is None:
                try:
                    data = self._call(KEV_URL, {})
                    cached = [v["cveID"] for v in data.get("vulnerabilities", []) if "cveID" in v]
                    self._write("kev.json", cached)
                except VulnLookupError:
                    # KEV is an extra signal: fall back to an old copy, else carry on without it
                    cached = self._read("kev.json", None)
                    if cached is None:
                        self.kev_unavailable = True
                        cached = []
            self._kev = set(cached)
        return self._kev

    def _nvd(self, cpe: str) -> list[tuple[str, float]]:
        name = self._nvd_name(cpe)
        cached = self._as_cves(self._read(name, NVD_TTL))
        if cached is not None:
            return cached
        spacing = SPACING_WITH_KEY if self.api_key else SPACING_NO_KEY
        if self._last_nvd is not None:
            wait = spacing - (time.monotonic() - self._last_nvd)
            if wait > 0:
                self.sleep(wait)
        headers = {"apiKey": self.api_key} if self.api_key else None
        try:
            data = self._call(NVD_URL, {"cpeName": _full_cpe(cpe), "resultsPerPage": 2000}, headers)
        finally:
            self._last_nvd = time.monotonic()
        cves = sorted(
            ((v["cve"]["id"], _score(v["cve"])) for v in data.get("vulnerabilities", []) if "cve" in v),
            key=lambda item: item[1],
            reverse=True,
        )
        self._write(name, cves)
        return cves

    def cached(self, cpe: str) -> VulnReport | None:
        """Report from the cache only (any age), for when the database cannot be reached."""
        cves = self._as_cves(self._read(self._nvd_name(cpe), None))
        if cves is None:
            return None
        kev = self._read("kev.json", None) or []
        return VulnReport(cpe, cves, [c for c, _ in cves if c in set(kev)])

    def lookup(self, cpe: str) -> VulnReport:
        cves = self._nvd(cpe)
        kev_ids = self._kev_ids() if cves else set()
        return VulnReport(cpe, cves, [c for c, _ in cves if c in kev_ids])


def severity_for(report: VulnReport, backported: bool = False) -> Severity:
    """backported: the banner names a distribution package, whose maintainers often
    patch without changing the upstream version, so cap at high unless exploited."""
    top = report.max_score
    if report.kev:
        return Severity.CRITICAL
    if top >= 9.0:
        return Severity.HIGH if backported else Severity.CRITICAL
    if top >= 7.0:
        return Severity.HIGH
    if top >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def vuln_finding(target: str, port: int, proto: str, sv: ServiceVersion, report: VulnReport) -> Finding | None:
    if not report.cves:
        return None
    top = ", ".join(f"{c} ({s:g})" for c, s in report.cves[:3])
    backported = bool(sv.os_hint and sv.os_hint != "Windows")
    return Finding(
        severity_for(report, backported),
        "scan.vulnerable_version",
        target,
        {
            "port": port,
            "proto": proto,
            "product": sv.label,
            "count": len(report.cves),
            "max": f"{report.max_score:g}",
            "top": top,
            "kev": ", ".join(report.kev),
            "backport": backported,
            "distro": sv.os_hint or "",
        },
    )
