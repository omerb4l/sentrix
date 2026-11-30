"""Shared finding model and output helpers."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}[self.value]


@dataclass
class Finding:
    severity: Severity
    key: str
    target: str
    params: dict[str, Any] = field(default_factory=dict)


def sort_findings(fs: list[Finding]) -> list[Finding]:
    return sorted(fs, key=lambda f: f.severity.rank, reverse=True)


def _render(f: Finding, lang: str) -> tuple[str, str]:
    from sentrix.i18n import render

    return render(f, lang)


def findings_to_json(fs: list[Finding], lang: str = "en") -> str:
    out = []
    for f in sort_findings(fs):
        title, detail = _render(f, lang)
        out.append(
            {
                "severity": f.severity.value,
                "title": title,
                "detail": detail,
                "target": f.target,
                "params": f.params,
            }
        )
    return json.dumps(out, indent=2, ensure_ascii=False, default=str)
