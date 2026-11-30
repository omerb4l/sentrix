"""Network port scanner. TCP connect scan works for every user; SYN and UDP
scans use raw packets (Scapy) and need root."""

from __future__ import annotations

import ipaddress
import logging
import os
import re
import socket
import threading
from collections.abc import Callable
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field

from sentrix.modules.fingerprint import ServiceVersion, grab_banner, guess_os, os_hint, parse_banner
from sentrix.report import Finding, Severity, sort_findings

MAX_BANNER_GRABS = 100  # extra banner reads after a scan; protects accept-all firewalls and huge scans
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
        "banner": f"Banner: {banner[:60]}" if banner else "",
        "raw_banner": banner,
        "version": "",
    }
    if port in RISKY_PORTS:
        return Finding(Severity.HIGH, "scan.risky_port", host, params)
    return Finding(Severity.INFO, "scan.port_open", host, params)


def _clean_banner(data: bytes) -> str:
    text = data.decode("utf-8", "replace")
    text = "".join(c if c.isprintable() else " " for c in text)
    return " ".join(text.split())[:256]


def _connect_one(host: str, port: int, timeout: float) -> tuple[bool, str]:
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(0.5)
            try:
                banner = _clean_banner(s.recv(256))
            except OSError:
                banner = ""
            return True, banner
    except OSError:
        return False, ""


def _connect_scan(targets, ports, timeout, threads, progress, stop: threading.Event | None) -> list[Finding]:
    """Sliding-window scan: at most threads*4 jobs are queued at once, and a set
    stop event (Ctrl+C, app closed) ends the scan without draining the queue."""
    total = len(targets) * len(ports)
    jobs = ((h, p) for h in targets for p in ports)
    window = max(1, threads) * 4
    pending: dict[Future, tuple[str, int]] = {}
    found: list[Finding] = []
    done = 0
    pool = ThreadPoolExecutor(max_workers=max(1, min(threads, total)))

    def stopped() -> bool:
        return stop is not None and stop.is_set()

    def fill() -> None:
        while len(pending) < window and not stopped():
            try:
                h, p = next(jobs)
            except StopIteration:
                return
            pending[pool.submit(_connect_one, h, p, timeout)] = (h, p)

    try:
        fill()
        while pending and not stopped():
            finished, _ = wait(pending, return_when=FIRST_COMPLETED)
            for fut in finished:
                h, p = pending.pop(fut)
                ok, banner = fut.result()
                if ok:
                    found.append(_finding(h, p, "tcp", banner))
                done += 1
                if progress:
                    progress(done, total)
            fill()
    finally:
        pool.shutdown(wait=False, cancel_futures=True)
    return found


def patch_scapy_bpf() -> None:
    """Scapy's BSD/macOS BPF reader (L2bpfListenSocket.extract_frames) recurses once
    per captured frame. A large scan on loopback fills the BPF buffer with more than
    ~1000 small frames, hits RecursionError and Scapy closes the socket. Replace it
    with an equivalent loop. No-op where the BPF backend does not exist."""
    try:
        from scapy.arch.bpf import supersocket as bpf
    except Exception:  # not a BSD/macOS build of Scapy
        return
    cls = bpf.L2bpfListenSocket
    if getattr(cls, "_sentrix_iterative", False):
        return

    def extract_frames(self, bpf_buffer: bytes) -> None:
        offset, total = 0, len(bpf_buffer)
        while total - offset >= bpf._bpf_hdr_len:
            hdr = bpf.bpf_hdr.from_buffer_copy(bpf_buffer, offset)
            if hdr.bh_datalen == 0:
                return
            start = offset + hdr.bh_hdrlen
            frame = bpf_buffer[start : start + hdr.bh_caplen]
            if bpf._NANOTIME:
                ts = hdr.bh_tstamp.tv_sec + 1e-9 * hdr.bh_tstamp.tv_nsec
            else:
                ts = hdr.bh_tstamp.tv_sec + 1e-6 * hdr.bh_tstamp.tv_usec
            self.received_frames.append((self.guessed_cls, frame, ts))
            end = cls.bpf_align(hdr.bh_hdrlen, hdr.bh_caplen)
            if total - offset - end < 20:
                return
            offset += end

    cls.extract_frames = extract_frames
    cls._sentrix_iterative = True


def _reply_ttl(host: str, recv) -> int | None:
    """TTL of a TCP reply that really came from the target (not an ICMP error from a router)."""
    from scapy.all import IP, TCP

    if recv.haslayer(IP) and recv.haslayer(TCP) and recv[IP].src == host:
        return int(recv[IP].ttl)
    return None


def _raw_scan(targets, ports, timeout, scan_type, progress, ttls: dict[str, list[int]] | None = None) -> list[Finding]:
    from scapy.all import ICMP, IP, TCP, UDP, conf, send, sr  # slow import, root only

    patch_scapy_bpf()
    logging.getLogger("scapy").setLevel(logging.CRITICAL)  # failures surface as our own warning
    conf.verb = 0
    found: list[Finding] = []
    total = len(targets) * len(ports)
    done = 0
    for host in targets:
        if scan_type == "syn":
            ans, _ = sr(IP(dst=host) / TCP(dport=ports, flags="S"), timeout=max(1.0, timeout * 4), retry=1)
            for sent, recv in ans:
                ttl = _reply_ttl(host, recv)
                if ttls is not None and ttl is not None:
                    ttls.setdefault(host, []).append(ttl)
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


def _enrich(
    findings: list[Finding],
    ttls: dict[str, list[int]],
    warnings: list[str],
    vulns: bool,
    vulndb,
    stop: threading.Event | None,
) -> list[Finding]:
    """Add product/version to open TCP ports, an OS guess per host and, when asked,
    known-vulnerability findings. Never raises because of the network."""
    tcp = [f for f in findings if f.params.get("proto") == "tcp"]
    budget = [MAX_BANNER_GRABS]
    lock = threading.Lock()

    def banner_for(f: Finding) -> str:
        if f.params.get("raw_banner"):
            return f.params["raw_banner"]
        if stop is not None and stop.is_set():
            return ""
        with lock:
            if budget[0] <= 0:
                return ""
            budget[0] -= 1
        return grab_banner(f.target, f.params["port"], timeout=1.0)

    pool = ThreadPoolExecutor(max_workers=max(1, min(20, len(tcp))))
    try:
        banners = list(pool.map(banner_for, tcp))
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    versions: list[tuple[Finding, ServiceVersion]] = []
    hints: dict[str, list[str]] = {}
    for f, banner in zip(tcp, banners):
        if banner and not f.params.get("raw_banner"):
            f.params["raw_banner"] = banner
            f.params["banner"] = f"Banner: {banner[:60]}"
        hint = os_hint(banner) if banner else None
        if hint:
            hints.setdefault(f.target, []).append(hint)
        sv = parse_banner(banner)
        if sv is None:
            continue
        f.params["version"] = f" · {sv.label}"
        versions.append((f, sv))

    extra: list[Finding] = []
    for host in sorted({f.target for f in findings} | set(ttls)):
        guess = guess_os(ttls.get(host, []), hints.get(host, []))
        if guess:
            extra.append(Finding(Severity.INFO, "scan.os_guess", host, {"label": guess[0], "evidence": guess[1]}))

    if vulns:
        from sentrix.modules.vulns import VulnDB, VulnLookupError, vuln_finding

        db = vulndb or VulnDB()
        reports: dict = {}
        offline = False
        for f, sv in versions:
            if sv.cpe is None or (stop is not None and stop.is_set()):
                continue
            if sv.cpe not in reports:
                if offline:  # database unreachable: still show what is already cached
                    reports[sv.cpe] = db.cached(sv.cpe)
                else:
                    try:
                        reports[sv.cpe] = db.lookup(sv.cpe)
                    except VulnLookupError:
                        offline = True
                        warnings.append("scan.vulns_unavailable")
                        reports[sv.cpe] = db.cached(sv.cpe)
            report = reports[sv.cpe]
            vf = vuln_finding(f.target, f.params["port"], f.params["proto"], sv, report) if report else None
            if vf:
                extra.append(vf)
        if getattr(db, "kev_unavailable", False):
            warnings.append("scan.kev_unavailable")
    return findings + extra


def scan(
    targets: list[str],
    ports: list[int],
    scan_type: str = "auto",
    timeout: float = 0.5,
    threads: int = 200,
    progress: Progress | None = None,
    stop: threading.Event | None = None,
    vulns: bool = False,
    vulndb=None,
) -> ScanResult:
    warnings: list[str] = []
    ttls: dict[str, list[int]] = {}
    if scan_type == "auto":
        scan_type = "syn" if is_root() else "connect"
    if scan_type in ("syn", "udp") and not is_root():
        warnings.append("scan.need_root")
        scan_type = "connect"
    findings: list[Finding] = []
    if scan_type != "connect":
        try:
            findings = _raw_scan(targets, ports, timeout, scan_type, progress, ttls)
        except Exception:  # raw sockets can fail (no BPF access, loopback quirks): degrade, don't crash
            warnings.append("scan.raw_failed")
            scan_type = "connect"
        else:
            if scan_type == "syn" and not findings and any(ipaddress.ip_address(t).is_loopback for t in targets):
                warnings.append("scan.raw_no_answer")
                scan_type = "connect"
    if scan_type == "connect":
        findings = _connect_scan(targets, ports, timeout, threads, progress, stop)
    findings.sort(key=lambda f: (f.target, f.params["port"]))
    findings = _enrich(findings, ttls, warnings, vulns, vulndb, stop)
    return ScanResult(sort_findings(findings), scan_type, warnings)
