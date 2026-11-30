"""Basic web vulnerability checks: headers, cookies, disclosure, exposed
paths and two lightweight active probes (reflected XSS, SQL errors)."""

from __future__ import annotations

import re
import uuid
from functools import lru_cache
from importlib import resources
from urllib.parse import parse_qsl, urlencode, urljoin, urlparse, urlunparse

import requests

from sentrix.report import Finding, Severity, sort_findings

SECURITY_HEADERS = (
    "Content-Security-Policy",
    "Strict-Transport-Security",
    "X-Frame-Options",
    "X-Content-Type-Options",
    "Referrer-Policy",
)
HIGH_RISK_PATHS = {"/.git/HEAD", "/.env", "/backup.zip", "/backup.sql", "/config.php.bak"}
XSS_MARKER = "sntx<\"'>7319"
SQL_ERRORS = re.compile(
    r"SQL syntax|mysql_fetch|ORA-\d{5}|PostgreSQL.*ERROR|pg_query|SQLite3?::|sqlite3\.OperationalError|"
    r"Unclosed quotation mark|Microsoft OLE DB|ODBC SQL Server Driver|SQLSTATE\[",
    re.IGNORECASE,
)
USER_AGENT = "sentrix/0.1 (+security self-assessment)"
HREF_RE = re.compile(r"""href\s*=\s*["']([^"'#]+)["']""", re.IGNORECASE)
MAX_LINKED_PROBES = 5


def normalize_url(raw: str) -> str:
    url = (raw or "").strip()
    if not url:
        raise ValueError(raw)
    if "://" not in url:
        url = "http://" + url
    parts = urlparse(url)
    if parts.scheme not in ("http", "https") or not parts.netloc:
        raise ValueError(raw)
    return url


@lru_cache(maxsize=1)
def _paths() -> tuple[str, ...]:
    text = resources.files("sentrix.data").joinpath("web_paths.txt").read_text()
    return tuple(p.strip() for p in text.splitlines() if p.strip())


def _get(session: requests.Session, url: str, timeout: float, redirects: bool = True) -> requests.Response:
    return session.get(url, timeout=timeout, allow_redirects=redirects)


def _cookie_findings(resp: requests.Response, target: str, https: bool) -> list[Finding]:
    out = []
    try:
        raw = resp.raw.headers.getlist("Set-Cookie")
    except AttributeError:
        raw = [resp.headers["Set-Cookie"]] if "Set-Cookie" in resp.headers else []
    for cookie in raw:
        name = cookie.split("=", 1)[0].strip()
        attrs = {a.strip().split("=")[0].lower() for a in cookie.split(";")[1:]}
        missing = []
        if "httponly" not in attrs:
            missing.append("HttpOnly")
        if "samesite" not in attrs:
            missing.append("SameSite")
        if https and "secure" not in attrs:
            missing.append("Secure")
        for flag in missing:
            out.append(Finding(Severity.LOW, "web.cookie_flag", target, {"cookie": name, "flag": flag}))
    return out


def _path_findings(session: requests.Session, base: str, timeout: float) -> list[Finding]:
    out = []
    try:
        soft = _get(session, f"{base}/{uuid.uuid4().hex}", timeout, redirects=False)
        soft_sig = (soft.status_code, len(soft.content))
    except requests.RequestException:
        soft_sig = None
    for path in _paths():
        try:
            r = _get(session, base + path, timeout, redirects=False)
        except requests.RequestException:
            continue
        if r.status_code != 200 or (r.status_code, len(r.content)) == soft_sig:
            continue
        sev = Severity.HIGH if path in HIGH_RISK_PATHS else Severity.MEDIUM
        out.append(Finding(sev, "web.sensitive_path", base + path, {"path": path, "status": r.status_code}))
    return out


def _with_param(url: str, name: str, value: str) -> str:
    parts = urlparse(url)
    params = [(k, value if k == name else v) for k, v in parse_qsl(parts.query, keep_blank_values=True)]
    return urlunparse(parts._replace(query=urlencode(params)))


def _probe_findings(session: requests.Session, url: str, baseline: str, timeout: float) -> list[Finding]:
    out = []
    params = parse_qsl(urlparse(url).query, keep_blank_values=True)
    for name, value in params:
        try:
            r = _get(session, _with_param(url, name, XSS_MARKER), timeout)
            if XSS_MARKER in r.text:
                out.append(Finding(Severity.HIGH, "web.xss_reflected", url, {"param": name}))
            r = _get(session, _with_param(url, name, value + "'"), timeout)
            if SQL_ERRORS.search(r.text) and not SQL_ERRORS.search(baseline):
                out.append(Finding(Severity.HIGH, "web.sqli_error", url, {"param": name}))
        except requests.RequestException:
            continue
    return out


def _linked_param_urls(page_url: str, html: str) -> list[str]:
    """Same-origin links on the page that carry query parameters (probe candidates)."""
    origin = urlparse(page_url).netloc
    out: list[str] = []
    seen: set[tuple[str, frozenset[str]]] = {_endpoint(page_url)}
    for href in HREF_RE.findall(html):
        link = urljoin(page_url, href)
        parts = urlparse(link)
        if parts.netloc != origin or not parts.query:
            continue
        endpoint = _endpoint(link)
        if endpoint in seen:  # same page + same parameter names: probing again finds the same issue
            continue
        seen.add(endpoint)
        out.append(link)
        if len(out) >= MAX_LINKED_PROBES:
            break
    return out


def _endpoint(url: str) -> tuple[str, frozenset[str]]:
    parts = urlparse(url)
    return parts.path, frozenset(k for k, _ in parse_qsl(parts.query, keep_blank_values=True))


def scan_web(url: str, probe: bool = True, timeout: float = 5) -> list[Finding]:
    url = normalize_url(url)
    session = requests.Session()
    session.headers["User-Agent"] = USER_AGENT
    try:
        resp = _get(session, url, timeout)
    except requests.RequestException as exc:
        return [Finding(Severity.INFO, "web.unreachable", url, {"error": type(exc).__name__})]

    final = urlparse(resp.url)
    https = final.scheme == "https"
    base = f"{final.scheme}://{final.netloc}"
    findings: list[Finding] = []

    for header in SECURITY_HEADERS:
        if header not in resp.headers:
            findings.append(Finding(Severity.MEDIUM, "web.missing_header", base, {"header": header}))
    for header in ("Server", "X-Powered-By"):
        value = resp.headers.get(header, "")
        if re.search(r"\d", value):
            findings.append(Finding(Severity.LOW, "web.server_disclosure", base, {"header": header, "value": value}))
    if not https:
        findings.append(Finding(Severity.MEDIUM, "web.no_https", base))
    findings += _cookie_findings(resp, base, https)
    findings += _path_findings(session, base, timeout)
    if probe:
        findings += _probe_findings(session, url, resp.text, timeout)
        for link in _linked_param_urls(resp.url, resp.text):
            if link == url:
                continue
            try:
                baseline = _get(session, link, timeout).text
            except requests.RequestException:
                continue
            findings += _probe_findings(session, link, baseline, timeout)
    return sort_findings(findings)
