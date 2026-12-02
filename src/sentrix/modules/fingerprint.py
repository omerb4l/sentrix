"""Service version detection from banners, and a best-effort OS guess."""

from __future__ import annotations

import re
import socket
import ssl
from dataclasses import dataclass

HTTP_PORTS = frozenset({80, 443, 8000, 8008, 8080, 8443, 8888, 3000, 5000})
TLS_PORTS = frozenset({443, 8443})

# (regex, product label, "vendor:product" for the CPE or None). Group 1 = version, optional group 2 = update.
_RULES: list[tuple[re.Pattern[str], str, str | None]] = [
    (re.compile(r"OpenSSH[_ ](\d+(?:\.\d+)+)(p\d+)?", re.I), "OpenSSH", "openbsd:openssh"),
    (re.compile(r"dropbear_(\d+(?:\.\d+)+)", re.I), "Dropbear", "dropbear_ssh_project:dropbear_ssh"),
    (re.compile(r"Apache/(\d+(?:\.\d+)+)"), "Apache", "apache:http_server"),
    (re.compile(r"nginx/(\d+(?:\.\d+)+)"), "nginx", "f5:nginx"),
    (re.compile(r"Microsoft-IIS/(\d+(?:\.\d+)+)"), "IIS", "microsoft:internet_information_services"),
    (re.compile(r"lighttpd/(\d+(?:\.\d+)+)"), "lighttpd", "lighttpd:lighttpd"),
    (re.compile(r"vsFTPd (\d+(?:\.\d+)+)", re.I), "vsftpd", "beasts:vsftpd"),
    (re.compile(r"ProFTPD (\d+(?:\.\d+)+)"), "ProFTPD", "proftpd:proftpd"),
    (re.compile(r"Exim (\d+(?:\.\d+)+)"), "Exim", "exim:exim"),
    (re.compile(r"(?:5\.5\.5-)?(\d+\.\d+\.\d+)-MariaDB", re.I), "MariaDB", "mariadb:mariadb"),
    (re.compile(r"\b(\d+\.\d+\.\d+)(?:-[\w.]+)?\b.*mysql_native_password"), "MySQL", "oracle:mysql"),
]
_GENERIC = re.compile(r"\b([A-Za-z][\w.-]*)/(\d+(?:\.\d+)+)")
_OS_HINTS = [
    (re.compile(r"\bUbuntu\b", re.I), "Ubuntu"),
    (re.compile(r"\bDebian\b|\bdeb\d+u\d+", re.I), "Debian"),
    (re.compile(r"\bRaspbian\b", re.I), "Raspbian"),
    (re.compile(r"\bCentOS\b", re.I), "CentOS"),
    (re.compile(r"\bRed ?Hat\b|\bel[789]\b", re.I), "Red Hat"),
    (re.compile(r"\bFedora\b", re.I), "Fedora"),
    (re.compile(r"\bFreeBSD\b", re.I), "FreeBSD"),
    (re.compile(r"\bWin(?:32|64|dows)\b|Microsoft", re.I), "Windows"),
]
_LINUX_DISTROS = {"Ubuntu", "Debian", "Raspbian", "CentOS", "Red Hat", "Fedora"}


@dataclass(frozen=True)
class ServiceVersion:
    product: str
    version: str
    cpe: str | None
    os_hint: str | None

    @property
    def label(self) -> str:
        return f"{self.product} {self.version}"


def os_hint(text: str) -> str | None:
    for pattern, name in _OS_HINTS:
        if pattern.search(text):
            return name
    return None


def parse_banner(banner: str) -> ServiceVersion | None:
    text = "".join(c if c.isprintable() else " " for c in banner or "")
    if not text.strip():
        return None
    hint = os_hint(text)
    for pattern, product, vendor_product in _RULES:
        m = pattern.search(text)
        if not m:
            continue
        version = m.group(1)
        update = m.group(2) if m.lastindex and m.lastindex >= 2 else None
        cpe = f"cpe:2.3:a:{vendor_product}:{version}" + (f":{update}" if update else "") if vendor_product else None
        return ServiceVersion(product, version + (update or ""), cpe, hint)
    m = _GENERIC.search(text)
    if m and m.group(1).upper() != "HTTP":
        return ServiceVersion(m.group(1), m.group(2), None, hint)
    return None


def clean_banner(data: bytes, limit: int = 256) -> str:
    """Printable text from a service greeting. Mostly-binary data (a protocol handshake,
    not a text banner) returns "" instead of a row of replacement characters."""
    if not data:
        return ""
    texty = sum(1 for b in data if 32 <= b < 127 or b in (9, 10, 13))
    if texty / len(data) < 0.6:
        return ""
    text = data.decode("utf-8", "replace")
    text = "".join(c if c.isprintable() and c != "\ufffd" else " " for c in text)
    return " ".join(text.split())[:limit]


_clean = clean_banner


def _http_server_header(sock: socket.socket, host: str) -> str:
    sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: sentrix\r\n\r\n".encode())
    data = b""
    while b"\r\n\r\n" not in data and len(data) < 8192:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
    for line in data.decode("latin-1").split("\r\n")[1:]:
        name, _, value = line.partition(":")
        if name.strip().lower() == "server":
            return _clean(value.encode())
    return ""


def grab_banner(host: str, port: int, timeout: float = 1.0) -> str:
    """Read what a service says first; for web ports ask for the Server header. Never raises."""
    try:
        with socket.create_connection((host, port), timeout=timeout) as raw:
            raw.settimeout(timeout)
            if port in HTTP_PORTS:
                if port in TLS_PORTS:
                    ctx = ssl.create_default_context()
                    ctx.check_hostname = False
                    ctx.verify_mode = ssl.CERT_NONE
                    with ctx.wrap_socket(raw, server_hostname=host) as tls:
                        return _http_server_header(tls, host)
                return _http_server_header(raw, host)
            return _clean(raw.recv(256))
    except (OSError, ValueError):
        return ""


def guess_os(ttls: list[int], hints: list[str]) -> tuple[str, str] | None:
    """Return (label, evidence) or None when there is nothing to go on."""
    evidence = []
    family = None
    if ttls:
        ttl = max(ttls)
        bucket = 64 if ttl <= 64 else 128 if ttl <= 128 else 255
        family = {64: "Linux / macOS / BSD", 128: "Windows", 255: "network device (router, switch)"}[bucket]
        evidence.append(f"TTL {ttl}")
    hint = next((h for h in hints if h), None)
    if hint:
        evidence.append(f"banner: {hint}")
        if hint in _LINUX_DISTROS:
            family = f"Linux ({hint})"
        else:
            family = hint
    if family is None:
        return None
    return family, ", ".join(evidence)
