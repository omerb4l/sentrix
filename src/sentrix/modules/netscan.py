"""Network port scanner. TCP connect scan works for every user; SYN and UDP
scans use raw packets (Scapy) and need root."""

from __future__ import annotations

import ipaddress
import os
import re
import socket
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field

from sentrix.report import Finding, Severity, sort_findings

RISKY_PORTS = {21, 23, 445, 3389, 6379, 27017, 5900, 1433, 3306, 9200}
MAX_HOSTS_PREFIX = 24
HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$")

Progress = Callable[[int, int], None]


class TargetError(ValueError):
    def __init__(self, key: str, value: str):
        super().__init__(value)
        self.key = key
        self.value = value


@dataclass
class ScanResult:
    findings: list[Finding]
    scan_type: str
    warnings: list[str] = field(default_factory=list)


def is_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def parse_targets(raw: str) -> list[str]:
    value = (raw or "").strip()
    if not value:
        raise TargetError("err.invalid_target", raw)
    if "/" in value:
        try:
            net = ipaddress.ip_network(value, strict=False)
        except ValueError:
            raise TargetError("err.invalid_target", raw) from None
        if net.version == 4 and net.prefixlen < MAX_HOSTS_PREFIX or net.version == 6 and net.prefixlen < 120:
            raise TargetError("err.cidr_too_large", raw)
        hosts = [str(h) for h in net.hosts()]
        return hosts or [str(net.network_address)]
    try:
        return [str(ipaddress.ip_address(value))]
    except ValueError:
        pass
    if re.fullmatch(r"[\d.]+", value) or not HOSTNAME_RE.match(value):
        raise TargetError("err.invalid_target", raw)
    try:
        return [socket.gethostbyname(value)]
    except OSError:
        raise TargetError("err.invalid_target", raw) from None


def parse_ports(raw: str) -> list[int]:
    ports: set[int] = set()
    text = (raw or "").strip()
    if not text:
        raise ValueError(raw)
    for part in text.split(","):
        part = part.strip()
        if "-" in part:
            a, _, b = part.partition("-")
            lo, hi = int(a), int(b)
            if lo > hi:
                raise ValueError(raw)
            ports.update(range(lo, hi + 1))
        else:
            ports.add(int(part))
    if not ports or min(ports) < 1 or max(ports) > 65535:
        raise ValueError(raw)
    return sorted(ports)


def _service(port: int, proto: str) -> str:
    try:
        return socket.getservbyport(port, proto)
    except OSError:
        return "unknown"


def _finding(host: str, port: int, proto: str, banner: str) -> Finding:
    params = {
        "port": port,
        "proto": proto,
        "service": _service(port, proto),
        "banner": f"Banner: {banner}" if banner else "",
    }
    if port in RISKY_PORTS:
        return Finding(Severity.HIGH, "scan.risky_port", host, params)
    return Finding(Severity.INFO, "scan.port_open", host, params)


def _clean_banner(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())[:60]


def _connect_one(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.5)
            try:
                banner = _clean_banner(s.recv(128))
            except OSError:
                banner = ""
            return True, banner
    except OSError:
        return False, ""


def _connect_scan(targets, ports, timeout, threads, progress) -> list[Finding]:
    jobs = [(h, p) for h in targets for p in ports]
    found: list[Finding] = []
    with ThreadPoolExecutor(max_workers=max(1, min(threads, len(jobs)))) as pool:
        futures = {pool.submit(_connect_one, h, p, timeout): (h, p) for h, p in jobs}
        for done, fut in enumerate(as_completed(futures), 1):
            ok, banner = fut.result()
            if ok:
                h, p = futures[fut]
                found.append(_finding(h, p, "tcp", banner))
            if progress:
                progress(done, len(jobs))
    return found


def _raw_scan(targets, ports, timeout, scan_type, progress) -> list[Finding]:
    from scapy.all import ICMP, IP, TCP, UDP, conf, send, sr  # slow import, root only

    conf.verb = 0
    found: list[Finding] = []
    total = len(targets) * len(ports)
    done = 0
    for host in targets:
        if scan_type == "syn":
            ans, _ = sr(IP(dst=host) / TCP(dport=ports, flags="S"), timeout=max(1.0, timeout * 4), retry=1)
            for sent, recv in ans:
                if recv.haslayer(TCP) and (int(recv[TCP].flags) & 0x12) == 0x12:
                    found.append(_finding(host, sent[TCP].dport, "tcp", ""))
                    send(IP(dst=host) / TCP(dport=sent[TCP].dport, sport=sent[TCP].sport, flags="R"))
        else:
            ans, _ = sr(IP(dst=host) / UDP(dport=ports), timeout=max(1.0, timeout * 4))
            for sent, recv in ans:
                if recv.haslayer(UDP) and not recv.haslayer(ICMP):
                    found.append(_finding(host, sent[UDP].dport, "udp", ""))
        done += len(ports)
        if progress:
            progress(done, total)
    return found


def scan(
    targets: list[str],
    ports: list[int],
    scan_type: str = "auto",
    timeout: float = 0.5,
    threads: int = 200,
    progress: Progress | None = None,
) -> ScanResult:
    warnings: list[str] = []
    if scan_type == "auto":
        scan_type = "syn" if is_root() else "connect"
    if scan_type in ("syn", "udp") and not is_root():
        warnings.append("scan.need_root")
        scan_type = "connect"
    findings: list[Finding] = []
    if scan_type != "connect":
        try:
            findings = _raw_scan(targets, ports, timeout, scan_type, progress)
        except Exception:  # raw sockets can fail (no BPF access, loopback quirks): degrade, don't crash
            warnings.append("scan.raw_failed")
            scan_type = "connect"
    if scan_type == "connect":
        findings = _connect_scan(targets, ports, timeout, threads, progress)
    findings.sort(key=lambda f: (f.target, f.params["port"]))
    return ScanResult(sort_findings(findings), scan_type, warnings)
