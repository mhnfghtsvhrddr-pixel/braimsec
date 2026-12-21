"""Part 5 (report & compliance engine) unit tests: compliance map,
report builder (five sections, ordering, grades, fail-closed honesty),
and deterministic PDF rendering incl. Arabic."""
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from builder import (  # noqa: E402
    REPORT_VERSION, ReportError, build_report, lookup_compliance,
)
from pdf import render_pdf  # noqa: E402

GEN = "2026-01-01T00:00:00+00:00"


def _scan(**kw):
    s = {"id": "scan_1", "target_name": "acme-web",
         "status": "done", "finished_at": GEN, "engines_json": None}
    s.update(kw)
    return s


def _f(fid, **kw):
    f = {"id": fid, "tool": "semgrep", "rule_id": "some.rule",
         "severity": "error", "message": "m", "file": "a.py", "line": fid,
         "ai_verdict": None, "ai_confidence": None, "ai_explanation": None,
         "fix_diff": None, "fix_explanation": None, "fix_confidence": None,
         "fix_caveats": None}
    f.update(kw)
    return f


# --- compliance map -------------------------------------------------------

def test_map_versioned_and_conservative():
    assert REPORT_VERSION == "1.3.0"
    # dotted check_id (as semgrep emits it) must match
    hit = lookup_compliance(
        "home.hatch.workspace.rules.braimsec.taint.ssrf-requests", "semgrep")
    assert hit["owasp"]["code"] == "A10:2021"
    assert hit["cwe"]["id"] == "CWE-918"
    assert hit["map_version"] == "2.3.0"
    assert hit["provenance"] == "deterministic"
    # v2.0.0: SOC 2 + ISO 27001 columns populated for mapped rules
    assert hit["soc2"]["code"] == "CC6.1"
    assert hit["iso"]["code"] == "A.8.20"


def test_inject_rule_soc2_iso_mapping():
    hit = lookup_compliance(
        "home.hatch.workspace.rules.braimsec.inject.sqli", "semgrep")
    assert hit["owasp"]["code"] == "A03:2021"
    assert hit["soc2"]["code"] == "CC6.1"
    assert hit["iso"]["code"] == "A.8.28"
    assert hit["map_version"] == "2.3.0"


def test_iac_rule_soc2_iso_mapping():
    # v2.1.0: IaC packs mapped with conservative anchors
    hit = lookup_compliance(
        "home.hatch.workspace.rules.braimsec.terraform.sg-inline-open-to-world",
        "semgrep")
    assert hit["owasp"]["code"] == "A01:2021"
    assert hit["cwe"]["id"] == "CWE-732"
    assert hit["soc2"]["code"] == "CC6.1"
    assert hit["iso"]["code"] == "A.8.20"
    assert hit["map_version"] == "2.3.0"
    hit = lookup_compliance(
        "home.hatch.workspace.rules.braimsec.dockerfile.secrets-in-env",
        "semgrep")
    assert hit["cwe"]["id"] == "CWE-798"
    assert hit["iso"]["code"] == "A.5.17"
    # conservative: no soc2/iso anchor covers unencrypted storage -> None
    hit = lookup_compliance(
        "home.hatch.workspace.rules.braimsec.terraform.rds-no-encryption",
        "semgrep")
    assert hit["cwe"]["id"] == "CWE-311"
    assert hit["owasp"]["code"] == "A02:2021"
    assert hit["soc2"] is None
    assert hit["iso"] is None


def test_gitleaks_tool_level_mapping():
    hit = lookup_compliance("generic-api-key", "gitleaks")
    assert hit["cwe"]["id"] == "CWE-798"
    assert hit["owasp"]["code"] == "A07:2021"


def test_unknown_rule_unmapped():
    assert lookup_compliance("python.lang.security.foo", "semgrep") is None


# --- builder --------------------------------------------------------------

def test_five_sections_and_ordering():
    fs = [_f(1, severity="warning"),
          _f(2, severity="error", ai_verdict="vulnerable", ai_confidence=0.9),
          _f(3, severity="note")]
    r = build_report(_scan(), fs, generated_at=GEN)
    assert set(r) == {"meta", "executive", "findings", "honesty",
                      "compliance", "verification", "fix_plan"}
    assert [f["finding_id"] for f in r["findings"]] == [2, 1, 3]
    assert r["executive"]["grade"] == "B"  # 1 deterministic error
    assert r["executive"]["deterministic_errors"] == 1
    assert r["executive"]["ai_confirmed_errors"] == 1
    assert "confirmed_errors" not in r["executive"]  # v1.0 field retired
    assert r["executive"]["delta"]["baseline"].startswith("first scan")


def test_grade_f_many_deterministic_errors():
    fs = [_f(i, ai_verdict="vulnerable", ai_confidence=0.9)
          for i in range(1, 12)]
    r = build_report(_scan(), fs, generated_at=GEN)
    assert r["executive"]["grade"] == "F"
    assert r["executive"]["deterministic_errors"] == 11
    assert r["executive"]["ai_confirmed_errors"] == 11


def test_grade_counts_unreviewed_errors():
    # v1.1 behavior change: the grade no longer depends on AI review.
    # An engine-reported error counts whether or not the AI looked at it —
    # otherwise the grade would hinge on AI quota spend and AI false
    # negatives would inflate it.
    fs = [_f(i) for i in range(1, 12)]  # ai_verdict=None: never reviewed
    r = build_report(_scan(), fs, generated_at=GEN)
    assert r["executive"]["grade"] == "F"
    assert r["executive"]["deterministic_errors"] == 11
    assert r["executive"]["ai_confirmed_errors"] == 0


def test_ai_rejected_error_still_counts_in_grade():
    # The core honesty fix: an error the AI rejected ("not_vulnerable" is a
    # measured ~15% FN bucket on config/secrets) must not vanish from the
    # posture grade.
    fs = [_f(1, severity="error", ai_verdict="not_vulnerable",
             ai_confidence=0.4),
          _f(2, severity="error", ai_verdict="vulnerable",
             ai_confidence=0.9)]
    r = build_report(_scan(), fs, generated_at=GEN)
    exe = r["executive"]
    assert exe["deterministic_errors"] == 2
    assert exe["ai_confirmed_errors"] == 1  # supplementary opinion only
    assert exe["grade"] == "B"  # 2 deterministic errors
    assert "AI verdicts" in exe["grade_basis"]
    # honesty appendix reports both numbers too
    cov = r["honesty"]["coverage"]
    assert cov["deterministic_errors"] == 2
    assert cov["ai_confirmed_errors"] == 1


def test_delta_vs_previous():
    fs = [_f(1, severity="error", ai_verdict="vulnerable"),
          _f(2, severity="warning")]
    prev = {"scan_id": "scan_0", "finished_at": GEN,
            "counts": {"error": 3, "warning": 0, "note": 0}, "grade": "C"}
    r = build_report(_scan(), fs, prev=prev, generated_at=GEN)
    d = r["executive"]["delta"]
    assert d["error"] == -2 and d["warning"] == 1
    assert d["grade"] == {"prev": "C", "now": "B"}


def test_top_risks_cite_finding_ids_with_provenance():
    fs = [_f(7, ai_verdict="vulnerable", ai_confidence=0.88,
             ai_explanation="شرح عربي")]
    r = build_report(_scan(), fs, generated_at=GEN)
    top = r["executive"]["top_risks"]
    assert len(top) == 1
    assert top[0]["finding_id"] == 7
    assert top[0]["provenance"] == "ai"
    assert top[0]["confidence"] == 0.88


def test_honesty_fail_closed():
    with pytest.raises(ReportError):
        build_report({}, [], generated_at=GEN)
    with pytest.raises(ReportError):
        build_report({"id": "x"}, [], generated_at=GEN)


def test_honesty_appendix_content():
    fs = [_f(1, rule_id="x.rules.braimsec.taint.ssrf-requests")]
    r = build_report(_scan(), fs, target_dir=None, generated_at=GEN)
    h = r["honesty"]
    assert h["scope"]["target"] == "acme-web"
    assert h["not_covered"], "not_covered must never be empty"
    assert h["limitations"], "limitations must never be empty"
    joined = " ".join(h["not_covered"])
    assert "AI review: 0/1" in joined
    assert "zero-retention" in joined  # taint sources gone
    assert "not recorded" in joined    # engine versions
    assert r["findings"][0]["compliance"]["owasp"]["code"] == "A10:2021"


def test_compliance_rollup_and_unmapped():
    fs = [_f(1, rule_id="r.braimsec.taint.ssrf-requests"),
          _f(2, rule_id="nope.unknown")]
    r = build_report(_scan(), fs, generated_at=GEN)
    assert r["compliance"]["by_owasp"] == {"A10:2021": 1}
    assert r["compliance"]["unmapped"] == 1


def test_fix_plan_quick_wins():
    fs = [_f(1, fix_diff="--- a\n+++ b\n", fix_confidence=0.9,
             fix_explanation="إصلاح", fix_caveats="none"),
          _f(2)]
    r = build_report(_scan(), fs, generated_at=GEN)
    assert [q["finding_id"] for q in r["fix_plan"]["quick_wins"]] == [1]
    assert [q["finding_id"] for q in r["fix_plan"]["architectural"]] == [2]
    assert r["fix_plan"]["quick_wins"][0]["provenance"] == "ai"


# --- PDF ------------------------------------------------------------------

def test_pdf_deterministic_and_arabic():
    fs = [_f(1, rule_id="r.braimsec.taint.ssrf-requests",
             ai_verdict="vulnerable", ai_confidence=0.95,
             ai_explanation="هذا ثغرة SSRF حقيقية في requests.get")]
    r = build_report(_scan(), fs, generated_at=GEN)
    a, b = render_pdf(r), render_pdf(r)
    assert a == b, "same report must render byte-identical"
    assert a.startswith(b"%PDF-")
    assert b"DejaVuSans" in a, "Unicode font must be embedded"
    # timestamp is the only allowed variance
    r2 = build_report(_scan(), fs, generated_at="2026-02-02T00:00:00+00:00")
    assert render_pdf(r2) != a


def test_pdf_empty_scan():
    r = build_report(_scan(), [], generated_at=GEN)
    pdf = render_pdf(r)
    assert pdf.startswith(b"%PDF-")
    assert r["executive"]["grade"] == "A"


# --- priority-4 (2026-12-21): verification status + WSTG reference mapping ---

def test_wstg_reference_mapping_and_disclaimer():
    hit = lookup_compliance("braimsec.inject.js-sqli", "semgrep")
    assert hit["wstg"]["id"] == "WSTG-INPV-05"
    # IaC stays WSTG-unmapped: WSTG is a web-app testing guide
    iac = lookup_compliance("braimsec.dockerfile.explicit-root-user",
                            "semgrep")
    assert iac["wstg"] is None
    r = build_report(_scan(), [_f(1)], generated_at="2026-12-21T00:00:00Z")
    assert "not" in r["compliance"]["reference_disclaimer"]
    assert "certification" in r["compliance"]["reference_disclaimer"]
    assert any("human verification" in lim
               for lim in r["honesty"]["limitations"])


def test_verification_status_from_rescan_diff():
    cur = [{"id": 1, "tool": "semgrep",
            "rule_id": "braimsec.inject.js-sqli", "severity": "error",
            "message": "sqli", "file": "a.js", "line": 9, "col": 1},
           {"id": 2, "tool": "semgrep",
            "rule_id": "braimsec.inject.js-xss-response",
            "severity": "error", "message": "xss", "file": "b.js",
            "line": 3, "col": 1}]
    prev = [dict(cur[0], id=10, line=4),  # moved line -> persisting
            {"id": 11, "tool": "gitleaks", "rule_id": "generic-api-key",
             "severity": "error", "message": "secret", "file": "c.py",
             "line": 2}]
    r = build_report(_scan(), cur, prev={"scan_id": 1, "counts": {}},
                     prev_findings=prev,
                     generated_at="2026-12-21T00:00:00Z")
    assert r["verification"]["counts"] == {
        "new": 1, "persisting": 1, "fixed": 1, "not_verified": 0}
    by_id = {f["finding_id"]: f["verification_status"]
             for f in r["findings"]}
    assert by_id == {1: "persisting", 2: "new"}
    assert r["verification"]["fixed"][0]["file"] == "c.py"
    assert r["compliance"]["by_wstg"] == {"WSTG-INPV-05": 1,
                                          "WSTG-INPV-01": 1}
    assert r["executive"]["affected_files"] == 2
    assert r["findings"][0]["evidence"]["rule_id"]


def test_no_baseline_is_not_verified_never_fixed():
    r = build_report(_scan(), [_f(1)], generated_at="2026-12-21T00:00:00Z")
    assert r["verification"]["status"] == "not_verified"
    assert all(f["verification_status"] == "not_verified"
               for f in r["findings"])
    assert r["verification"]["counts"]["fixed"] == 0
