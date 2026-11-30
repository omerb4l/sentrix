"""Password strength analysis. The password never leaves the machine,
except for the optional breach check, which sends only 5 hex characters
of its SHA-1 hash (k-anonymity range API)."""

from __future__ import annotations

import hashlib
import math
import re
import string
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

import requests

from sentrix.i18n import t
from sentrix.report import Finding, Severity

GUESSES_PER_SECOND = 1e10
HIBP_URL = "https://api.pwnedpasswords.com/range/"
SEQUENCES = ("qwertyuiop", "asdfghjkl", "zxcvbnm", "1234567890", string.ascii_lowercase)


@dataclass
class PasswordReport:
    score: int
    entropy_bits: float
    crack_seconds: float
    findings: list[Finding]


@lru_cache(maxsize=1)
def _common() -> frozenset[str]:
    text = resources.files("sentrix.data").joinpath("common_passwords.txt").read_text()
    return frozenset(line.strip().lower() for line in text.splitlines() if line.strip())


def _pool(pw: str) -> int:
    pool = 0
    if any(c.islower() for c in pw):
        pool += 26
    if any(c.isupper() for c in pw):
        pool += 26
    if any(c in string.digits for c in pw):
        pool += 10
    if any(not c.isalnum() for c in pw):
        pool += 33
    if any(c.isalpha() and not c.isascii() for c in pw):
        pool += 30  # letters outside ASCII (ç, ğ, ü, ş, ö, ı, …)
    return pool


def _has_sequence(pw: str) -> bool:
    low = pw.lower()
    for seq in SEQUENCES:
        for s in (seq, seq[::-1]):
            for i in range(len(s) - 3):
                if s[i : i + 4] in low:
                    return True
    return False


def analyze_password(pw: str) -> PasswordReport:
    target = "password"
    if not pw:
        return PasswordReport(0, 0.0, 0.0, [Finding(Severity.HIGH, "pw.empty", target)])

    pool = _pool(pw)
    entropy = len(pw) * math.log2(pool) if pool else 0.0
    crack = (2**entropy) / 2 / GUESSES_PER_SECOND

    if entropy < 28:
        score = 0
    elif entropy < 36:
        score = 1
    elif entropy < 60:
        score = 2
    elif entropy < 80:
        score = 3
    else:
        score = 4

    findings: list[Finding] = []
    if pw.lower() in _common():
        findings.append(Finding(Severity.CRITICAL, "pw.common", target))
        score, crack = 0, 0.0
    if _has_sequence(pw):
        findings.append(Finding(Severity.MEDIUM, "pw.keyboard_seq", target))
        score = min(score, 1)
    if re.search(r"(.)\1{2,}", pw):
        findings.append(Finding(Severity.MEDIUM, "pw.repeat", target))
        score = min(score, 1)
    if len(pw) < 12:
        findings.append(Finding(Severity.LOW, "pw.short", target))
    classes = sum(
        [
            any(c.islower() for c in pw),
            any(c.isupper() for c in pw),
            any(c.isdigit() for c in pw),
            any(not c.isalnum() for c in pw),
        ]
    )
    if classes < 3:
        findings.append(Finding(Severity.LOW, "pw.low_variety", target))

    return PasswordReport(score, round(entropy, 1), crack, findings)


def check_breach(pw: str, timeout: float = 5) -> int | None:
    """Return how many times the password appears in known breaches, or None on error."""
    digest = hashlib.sha1(pw.encode("utf-8")).hexdigest().upper()
    prefix, suffix = digest[:5], digest[5:]
    try:
        resp = requests.get(HIBP_URL + prefix, timeout=timeout, headers={"Add-Padding": "true"})
        resp.raise_for_status()
    except requests.RequestException:
        return None
    for line in resp.text.splitlines():
        h, _, count = line.strip().partition(":")
        if h == suffix:
            return int(count)
    return 0


def format_duration(seconds: float, lang: str = "en") -> str:
    if seconds < 1:
        return t("dur.instant", lang)
    steps = (
        (60, 1, "dur.seconds"),
        (3600, 60, "dur.minutes"),
        (86400, 3600, "dur.hours"),
        (86400 * 365, 86400, "dur.days"),
        (86400 * 365 * 100, 86400 * 365, "dur.years"),
    )
    for limit, unit, key in steps:
        if seconds < limit:
            return t(key, lang, n=round(seconds / unit))
    return t("dur.centuries", lang)
