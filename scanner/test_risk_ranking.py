"""Contextual risk ranking tests (scanner/risk.py)."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from risk import cvss3_base_score, score_finding, sort_by_risk  # noqa: E402


def test_cvss3_known_vectors():
    # Published FIRST CVSS 3.1 calculator values.
    assert cvss3_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H") == 9.8
    assert cvss3_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss3_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N") == 7.5
    assert cvss3_base_score(
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N") == 6.1
    assert cvss3_base_score("not-a-vector") is None
    assert cvss3_base_score(None) is None
    assert cvss3_base_score("CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P") is None


def test_base_severity_bands():
    scores = {sev: score_finding({"severity": sev})["score"]
              for sev in ("error", "warning", "medium", "note")}
    assert scores["error"] > scores["warning"] > scores["medium"] \
        > scores["note"]


def test_secret_type_ranking():
    base = {"tool": "gitleaks", "severity": "error", "file": "a.py"}
    private = score_finding({**base, "rule_id": "private-key"})
    provider = score_finding({**base, "rule_id": "aws-access-token"})
    generic = score_finding({**base, "rule_id": "generic-api-key"})
    assert private["score"] > provider["score"] > generic["score"]
    assert any(f["factor"] == "secret_type" for f in private["factors"])


def test_osv_cvss_and_exploitability():
    base = {"tool": "osv", "rule_id": "GHSA-x", "severity": "warning",
            "file": "requirements.txt"}
    plain = score_finding(base)
    crit = score_finding({**base,
                          "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/"
                                         "S:U/C:H/I:H/A:H"})
    low = score_finding({**base, "cvss_score": 2.0})
    kev = score_finding({**base, "known_exploited": True})
    assert crit["score"] > plain["score"] > low["score"]
    assert kev["score"] == plain["score"] + 15
    assert any(f["factor"] == "cvss" for f in crit["factors"])
    # Absent fields add nothing — no invented exploitability.
    assert not any(f["factor"] in ("cvss", "known_exploited", "epss")
                   for f in plain["factors"])


def test_exposure_and_test_discount():
    prod = score_finding({"tool": "semgrep", "severity": "error",
                          "rule_id": "x.sql-injection",
                          "file": "config/prod/settings.py"})
    test = score_finding({"tool": "semgrep", "severity": "error",
                          "rule_id": "x.sql-injection",
                          "file": "tests/test_settings.py"})
    assert prod["score"] > test["score"]
    assert any(f["factor"] == "test_path_discount"
               for f in test["factors"])


def test_factors_explain_score():
    risk = score_finding({"tool": "gitleaks", "rule_id": "github-pat",
                          "severity": "error", "file": ".github/workflows/ci.yml"})
    total = sum(f["points"] for f in risk["factors"])
    assert risk["score"] == max(0, min(100, total))
    for f in risk["factors"]:
        assert f["explanation_en"] and f["explanation_ar"]
    assert risk["method"] == "braimsec-risk-v1"


def test_sort_by_risk_desc_and_stable():
    findings = [
        {"severity": "note", "rule_id": "a", "file": "a.py", "line": 1},
        {"severity": "error", "rule_id": "b", "file": "b.py", "line": 1},
        {"severity": "medium", "rule_id": "c", "file": "c.py", "line": 1},
    ]
    ordered = sort_by_risk(findings)
    assert [f["rule_id"] for f in ordered] == ["b", "c", "a"]
    assert all("risk" in f for f in ordered)
