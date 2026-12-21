"""Medium severity band tests: reachable, justified, consistent.

Semgrep WARNING + metadata impact MEDIUM/LOW -> "medium"; WARNING
with HIGH/absent impact stays "warning" (never downgrade unknown).
OSV MODERATE/MEDIUM -> "medium", HIGH -> "warning" (was overstated
as critical), CRITICAL -> "error".
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scan_engine  # noqa: E402
import sca  # noqa: E402


def test_semgrep_mapping():
    n = scan_engine.normalize_severity
    assert n("ERROR", {"impact": "LOW"}) == "error"
    assert n("WARNING", {"impact": "HIGH"}) == "warning"
    assert n("WARNING", {"impact": "MEDIUM"}) == "medium"
    assert n("WARNING", {"impact": "LOW"}) == "medium"
    assert n("WARNING", {}) == "warning"       # unknown: no downgrade
    assert n("WARNING", None) == "warning"
    assert n("INFO", {"impact": "MEDIUM"}) == "note"
    assert n(None, None) == "warning"


def test_osv_mapping():
    def sev(raw):
        return sca._severity({"database_specific": {"severity": raw}})
    assert sev("CRITICAL") == "error"
    assert sev("HIGH") == "warning"
    assert sev("MODERATE") == "medium"
    assert sev("MEDIUM") == "medium"
    assert sev("LOW") == "note"
    assert sev("WHATEVER") == "warning"  # unknown fallback unchanged


def test_osv_cvss_fields_extracted():
    vuln = {
        "id": "GHSA-test", "summary": "x",
        "severity": [{"type": "CVSS_V3",
                      "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/"
                               "C:H/I:H/A:H"}],
        "database_specific": {"severity": "HIGH"},
        "affected": [{"package": {"name": "pkg", "ecosystem": "PyPI"},
                      "ranges": [{"type": "ECOSYSTEM",
                                  "events": [{"introduced": "1"},
                                             {"fixed": "2.0.0"}]}]}],
    }
    f = sca.vuln_to_finding(vuln, sca.Package("pkg", "1.0", "PyPI",
                                              "requirements.txt", 1))
    assert f["severity"] == "warning"
    assert f["cvss_vector"].startswith("CVSS:3.1/")
    assert f["fixed_version"] == "2.0.0"
    assert f["end_line"] == 1
    # No exploitability fields invented when absent.
    assert "known_exploited" not in f and "epss" not in f


def test_sarif_medium_level_and_properties():
    finding = {"tool": "semgrep", "rule_id": "braimsec.kubernetes."
               "mutable-image-tag", "severity": "medium",
               "message": "latest tag", "file": "deploy.yaml",
               "line": 5, "end_line": 5, "col": 3,
               "snippet": "image: nginx:latest",
               "risk": {"score": 40, "band": "medium", "factors": []}}
    doc = scan_engine.to_sarif([finding])
    result = doc["runs"][0]["results"][0]
    assert result["level"] == "warning"  # SARIF has no medium level
    assert result["properties"]["braimsec_severity"] == "medium"
    region = result["locations"][0]["physicalLocation"]["region"]
    assert region["endLine"] == 5
    assert region["snippet"]["text"] == "image: nginx:latest"
