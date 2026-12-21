"""Risk ordering + evidence + medium band in reports."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from builder import build_report  # noqa: E402
from executive import build_executive_report  # noqa: E402
from sarif import build_sarif, validate_sarif  # noqa: E402

SCAN = {"id": 7, "target_name": "demo", "finished_at": "2026-12-21",
        "engines_json": '{"semgrep": "1.178.0"}'}

FINDINGS = [
    {"id": 1, "tool": "semgrep", "severity": "note",
     "rule_id": "x.hygiene", "message": "note finding",
     "file": "a.py", "line": 1},
    {"id": 2, "tool": "semgrep", "severity": "medium",
     "rule_id": "braimsec.kubernetes.mutable-image-tag",
     "message": "latest tag", "file": "deploy.yaml", "line": 5,
     "end_line": 5, "snippet": "image: nginx:latest",
     "snippet_start_line": 4},
    {"id": 3, "tool": "gitleaks", "severity": "error",
     "rule_id": "aws-access-token", "message": "Possible secret",
     "file": "config/prod.py", "line": 3, "end_line": 3,
     "snippet": 'aws_key = "AKIA•••LE"', "snippet_start_line": 2},
]


def test_builder_risk_order_counts_evidence():
    report = build_report(SCAN, FINDINGS, generated_at="2026-12-21")
    counts = report["executive"]["counts"]
    assert counts == {"error": 1, "warning": 0, "medium": 1, "note": 1}
    ids = [f["finding_id"] for f in report["findings"]]
    assert ids[0] == 3 and ids[-1] == 1  # risk desc
    top = report["executive"]["top_risks"][0]
    assert top["finding_id"] == 3
    assert top["risk"]["score"] > 75
    assert top["risk"]["factors"]
    ev = report["findings"][0]["evidence"]
    assert ev["snippet"] == 'aws_key = "AKIA•••LE"'
    assert ev["end_line"] == 3 and ev["snippet_start_line"] == 2
    med = [f for f in report["findings"] if f["finding_id"] == 2][0]
    assert med["severity"] == "medium"
    assert med["compliance"]["owasp"]["code"] == "A08:2021"


def test_executive_medium_band_and_risk():
    scans = [{"id": 7, "target_name": "demo",
              "finished_at": "2026-12-21", "total_findings": 3}]
    # Attach risk the way the engine does.
    sys.path.insert(0, os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "scanner"))
    from risk import attach_risk
    findings = [attach_risk(dict(f)) for f in FINDINGS]
    report = build_executive_report("Org", "demo", scans, findings,
                                    generated_at="2026-12-21")
    assert report["posture"]["medium"] == 1
    assert report["posture"]["critical"] == 1
    labels = [r["severity"] for r in report["risk_table"]]
    assert labels == ["حرجة", "عالية", "متوسطة", "منخفضة"]
    assert report["top_findings"][0]["risk_score"] is not None
    assert report["top_findings"][0]["risk_factors"]


def test_sarif_medium_evidence_risk():
    doc = build_sarif(FINDINGS)
    assert validate_sarif(doc) is True
    by_rule = {r["ruleId"]: r for r in doc["runs"][0]["results"]}
    med = by_rule["semgrep/braimsec.kubernetes.mutable-image-tag"]
    assert med["level"] == "warning"
    assert med["properties"]["braimsec_severity"] == "medium"
    region = med["locations"][0]["physicalLocation"]["region"]
    assert region["endLine"] == 5
    assert region["snippet"]["text"] == "image: nginx:latest"
