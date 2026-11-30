"""Connection log analysis: C2 beacon detection and traffic anomalies."""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from importlib import resources
from pathlib import Path

from sentrix.report import Finding, Severity, sort_findings

BEACON_MIN_CONNS = 10
BEACON_MAX_CV = 0.2
EXFIL_Z = 3.0
EXFIL_MIN_SOURCES = 5
PORTSCAN_PORTS = 20
PORTSCAN_WINDOW = 60.0
NIGHT_SHARE = 0.30
NIGHT_MIN_CONNS = 20
UNUSUAL_MIN_CONNS = 5
EXPECTED_HIGH_PORTS = {3306, 5432, 8080, 8443, 3389, 5900}


@dataclass
class Conn:
    ts: float
    src: str
    dst: str
    dport: int
    bytes: int


def sample_log_path() -> Path:
    return Path(str(resources.files("sentrix.data").joinpath("sample_conn.csv")))


def _parse_ts(raw: str) -> float:
    raw = raw.strip()
    try:
        ts = float(raw)
    except ValueError:
        ts = datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
    if not math.isfinite(ts):
        raise ValueError(raw)
    try:
        datetime.fromtimestamp(ts)
    except (OverflowError, OSError, ValueError):
        raise ValueError(raw) from None
    return ts


def _parse_csv(lines: list[str]) -> tuple[list[Conn], int]:
    conns: list[Conn] = []
    skipped = 0
    for i, line in enumerate(lines):
        if i == 0 and line.lower().startswith("timestamp"):
            continue
        parts = [p.strip() for p in line.split(",")]
        try:
            if len(parts) < 4:
                raise ValueError
            size = int(parts[4]) if len(parts) > 4 and parts[4] else 0
            conns.append(Conn(_parse_ts(parts[0]), parts[1], parts[2], int(parts[3]), size))
        except (ValueError, IndexError):
            skipped += 1
    return conns, skipped


def _parse_zeek(lines: list[str]) -> tuple[list[Conn], int]:
    fields: list[str] = []
    conns: list[Conn] = []
    skipped = 0
    for line in lines:
        if line.startswith("#"):
            if line.startswith("#fields"):
                fields = line.rstrip("\n").split("\t")[1:]
            continue
        if not line.strip():
            continue
        cols = line.rstrip("\n").split("\t")
        row = dict(zip(fields, cols))
        try:
            size = row.get("orig_bytes", "-")
            conns.append(
                Conn(
                    _parse_ts(row["ts"]),
                    row["id.orig_h"],
                    row["id.resp_h"],
                    int(row["id.resp_p"]),
                    int(size) if size not in ("-", "") else 0,
                )
            )
        except (KeyError, ValueError):
            skipped += 1
    return conns, skipped


def parse_log(path: Path, fmt: str = "auto") -> tuple[list[Conn], int]:
    """Parse a CSV or Zeek conn.log file. Returns (connections, skipped_line_count).
    Raises FileNotFoundError if the file does not exist."""
    text = Path(path).read_text(errors="replace")
    lines = text.splitlines()
    if not lines:
        return [], 0
    if fmt == "auto":
        fmt = "zeek" if lines[0].startswith(("#separator", "#fields")) else "csv"
    if fmt == "zeek":
        return _parse_zeek(lines)
    return _parse_csv(lines)


def detect_beacons(conns: list[Conn]) -> list[Finding]:
    groups: dict[tuple[str, str, int], list[Conn]] = defaultdict(list)
    for c in conns:
        groups[(c.src, c.dst, c.dport)].append(c)

    findings = []
    for (src, dst, port), group in groups.items():
        if len(group) < BEACON_MIN_CONNS:
            continue
        group.sort(key=lambda c: c.ts)
        gaps = [b.ts - a.ts for a, b in zip(group, group[1:])]
        mean = statistics.fmean(gaps)
        if mean <= 0:
            continue
        cv = statistics.pstdev(gaps) / mean
        if cv >= BEACON_MAX_CV:
            continue
        score = (1 - min(cv / BEACON_MAX_CV, 1)) * 0.7 + min(len(group) / 50, 1) * 0.3
        sizes = [c.bytes for c in group]
        size_mean = statistics.fmean(sizes)
        if size_mean > 0 and statistics.pstdev(sizes) / size_mean < 0.1:
            score = min(score + 0.1, 1.0)
        findings.append(
            Finding(
                Severity.CRITICAL if score >= 0.9 else Severity.HIGH,
                "log.beacon",
                f"{src} → {dst}:{port}",
                {
                    "src": src,
                    "dst": dst,
                    "port": port,
                    "count": len(group),
                    "interval": round(mean, 1),
                    "cv": round(cv, 3),
                    "score": round(score, 2),
                },
            )
        )
    return findings


def _exfil(conns: list[Conn]) -> list[Finding]:
    totals: dict[str, int] = defaultdict(int)
    for c in conns:
        totals[c.src] += c.bytes
    if len(totals) < EXFIL_MIN_SOURCES:
        return []
    values = list(totals.values())
    mean, std = statistics.fmean(values), statistics.pstdev(values)
    if std == 0:
        return []
    out = []
    for src, total in totals.items():
        z = (total - mean) / std
        if z > EXFIL_Z:
            out.append(Finding(Severity.HIGH, "log.exfil", src, {"src": src, "bytes": f"{total:,}", "z": round(z, 1)}))
    return out


def _portscan(conns: list[Conn]) -> list[Finding]:
    pairs: dict[tuple[str, str], list[Conn]] = defaultdict(list)
    for c in conns:
        pairs[(c.src, c.dst)].append(c)
    out = []
    for (src, dst), group in pairs.items():
        group.sort(key=lambda c: c.ts)
        best, span = 0, 0.0
        left = 0
        counts: dict[int, int] = defaultdict(int)
        for right, c in enumerate(group):
            counts[c.dport] += 1
            while c.ts - group[left].ts > PORTSCAN_WINDOW:
                old = group[left].dport
                counts[old] -= 1
                if counts[old] == 0:
                    del counts[old]
                left += 1
            if len(counts) > best:
                best, span = len(counts), c.ts - group[left].ts
        if best >= PORTSCAN_PORTS:
            out.append(
                Finding(
                    Severity.MEDIUM,
                    "log.portscan",
                    f"{src} → {dst}",
                    {"src": src, "dst": dst, "ports": best, "seconds": max(1, round(span))},
                )
            )
    return out


def _night(conns: list[Conn]) -> list[Finding]:
    per_src: dict[str, list[int]] = defaultdict(lambda: [0, 0])
    for c in conns:
        stats = per_src[c.src]
        stats[0] += 1
        if datetime.fromtimestamp(c.ts).hour < 5:
            stats[1] += 1
    out = []
    for src, (total, night) in per_src.items():
        if total >= NIGHT_MIN_CONNS and night / total > NIGHT_SHARE:
            out.append(Finding(Severity.LOW, "log.night", src, {"src": src, "pct": round(100 * night / total)}))
    return out


def _unusual_ports(conns: list[Conn]) -> list[Finding]:
    users: dict[int, set[str]] = defaultdict(set)
    hits: dict[tuple[str, str, int], int] = defaultdict(int)
    for c in conns:
        if c.dport > 1024 and c.dport not in EXPECTED_HIGH_PORTS:
            users[c.dport].add(c.src)
            hits[(c.src, c.dst, c.dport)] += 1
    out = []
    for (src, dst, port), count in hits.items():
        if len(users[port]) == 1 and count >= UNUSUAL_MIN_CONNS:
            out.append(
                Finding(
                    Severity.LOW,
                    "log.unusual_port",
                    f"{src} → {dst}:{port}",
                    {"src": src, "dst": dst, "port": port, "count": count},
                )
            )
    return out


def detect_anomalies(conns: list[Conn]) -> list[Finding]:
    return _exfil(conns) + _portscan(conns) + _night(conns) + _unusual_ports(conns)


def analyze_log(path: Path, fmt: str = "auto") -> tuple[list[Finding], int]:
    conns, skipped = parse_log(path, fmt)
    if not conns:
        return [], skipped
    return sort_findings(detect_beacons(conns) + detect_anomalies(conns)), skipped
