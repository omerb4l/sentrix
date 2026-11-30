import json

from sentrix.report import Finding, Severity, findings_to_json, sort_findings


def test_sort_findings_orders_by_severity():
    fs = [
        Finding(Severity.INFO, "a", "t"),
        Finding(Severity.CRITICAL, "b", "t"),
        Finding(Severity.MEDIUM, "c", "t"),
    ]
    assert [f.key for f in sort_findings(fs)] == ["b", "c", "a"]


def test_findings_to_json_roundtrip():
    data = json.loads(findings_to_json([Finding(Severity.HIGH, "x", "host")]))
    assert data[0]["severity"] == "high"
    assert {"title", "detail", "target"} <= set(data[0])
