"""BraimSec report builder — Proposal Part 5 (v1).

Assembles the five-section CISO report as pure data. Pure function of
stored data: no new scanning, no LLM calls. Deterministic: the same
inputs (+ the same ``generated_at``) always produce the same report.

Sections (§2):
  1. executive — one-page posture: grade A-F, severity counts, delta vs
     the previous scan, top-3 risks (each citing finding IDs).
  2. findings — every finding, ordered by severity then AI confidence,
     with AI verdict, compliance mapping, taint trace and fix suggestion.
  3. honesty — MANDATORY appendix: scope, engine versions, coverage,
     what was NOT covered, known limitations. The builder refuses to
     produce a report without it (fail-closed).
  4. compliance — OWASP/CWE rollup + unmapped count.
  5. fix_plan — prioritized checklist: quick wins vs architectural.

Provenance (§4.3): every AI-derived string carries
``provenance: "ai"`` + confidence; deterministic sections carry
``provenance: "deterministic"``. Nothing is silently rewritten.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

try:
    import yaml
except Exception:  # noqa: BLE001
    yaml = None

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "scanner"))
try:
    from risk import sort_by_risk, score_finding  # noqa: E402
except Exception:  # noqa: BLE001
    sort_by_risk = None
    score_finding = None

try:
    from taintflow import extract_taint_path, _is_taint_rule  # noqa: E402
except Exception:  # noqa: BLE001
    extract_taint_path = None

    def _is_taint_rule(rule_id):  # fallback if taintflow import fails
        return bool(rule_id) and "braimsec.taint." in rule_id

REPORT_VERSION = "1.3.0"
MAP_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "compliance_map.yaml")

SEVERITY_RANK = {"note": 0, "medium": 1, "warning": 2, "error": 3}

# Posture grade from DETERMINISTIC error count (v1.1 heuristic, documented):
# the grade counts engine-reported error-severity findings and never depends
# on AI verdicts. Rationale: the AI reviewer has a measured ~15% false-negative
# rate on config/secrets holdout, and gating the grade on AI opinions would
# (a) inflate the grade whenever the AI misses a real vulnerability, and
# (b) make the grade depend on whether the customer paid for AI review.
# AI confirmations are reported separately as supplementary opinion.
GRADE_BANDS = [(0, "A"), (2, "B"), (5, "C"), (10, "D")]

KNOWN_LIMITATIONS = [
    "Taint-flow traces are intra-file and intra-procedural (Python, v1); "
    "cross-file propagation is not traced.",
    "The report is a point-in-time snapshot of stored scan data — it does "
    "not re-scan and does not reflect code changed after the scan finished.",
    "The posture grade is deterministic: it counts engine-reported "
    "error-severity findings only. AI verdicts are opinions with confidence "
    "scores, not proofs, and are reported separately — never as grade inputs.",
    "Compliance mappings are conservative by design: unmapped findings are "
    "reported as unmapped, never force-fitted to a standard.",
    "OWASP WSTG entries are a methodological reference mapping only — "
    "they are not WSTG compliance, certification, or proof of test "
    "coverage. Automated scanning does not replace human verification of "
    "complex issues (business logic, authorization design, runtime "
    "behaviour).",
]

REFERENCE_DISCLAIMER = (
    "Reference mapping only: OWASP Top 10 / CWE / OWASP WSTG / SOC 2 / "
    "ISO 27001 entries classify findings for triage; they are not "
    "compliance, certification, or coverage proof. Automated scanning "
    "does not replace human verification of complex issues.")


class ReportError(Exception):
    """Raised when a report cannot be built honestly."""


# ---------------------------------------------------------------------------
# Compliance mapping
# ---------------------------------------------------------------------------

def _load_map():
    if yaml is None:
        return {"version": "unavailable", "mappings": []}
    with open(MAP_PATH, encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


_MAP = None


def compliance_map():
    global _MAP
    if _MAP is None:
        _MAP = _load_map()
    return _MAP


def lookup_compliance(rule_id, tool):
    """-> {owasp, cwe, pci, soc2, iso, map_version} or None (unmapped)."""
    cmap = compliance_map()
    for m in cmap.get("mappings", []):
        if m.get("tool") and tool == m["tool"]:
            hit = m
            break
        rid = m.get("rule") or ""
        if rid and rule_id and (rule_id == rid or rule_id.endswith(rid)):
            hit = m
            break
    else:
        return None
    return {
        "owasp": m.get("owasp"), "cwe": m.get("cwe"),
        "pci": m.get("pci"), "soc2": m.get("soc2"), "iso": m.get("iso"),
        "wstg": m.get("wstg"),
        "map_version": cmap.get("version", "unknown"),
        "provenance": "deterministic",
    }


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _is_error(f):
    """Engine-reported error severity — the deterministic grade input."""
    return f.get("severity") == "error"


def _ai_confirmed(f):
    """AI opinion only — supplementary signal, never a grade input."""
    return f.get("ai_verdict") == "vulnerable"


def _grade(deterministic_errors):
    for cap, g in GRADE_BANDS:
        if deterministic_errors <= cap:
            return g
    return "F"


def _ordered(findings):
    """Risk-first ordering (scanner/risk.py): contextual score desc,
    so a known-exploited CVE or a prod private key outranks a plain
    critical in a test fixture. Falls back to severity ordering when
    the risk module is unavailable."""
    if sort_by_risk is not None:
        return sort_by_risk(list(findings))
    return sorted(
        findings,
        key=lambda f: (-SEVERITY_RANK.get(f.get("severity") or "warning", 2),
                       -(f.get("ai_confidence") or 0),
                       f.get("id") or 0))


def _risk_of(f):
    risk = f.get("risk")
    if isinstance(risk, dict) and "score" in risk:
        return risk
    if score_finding is not None:
        return score_finding(f)
    return None


def _taint_trace(finding, target_dir):
    if not _is_taint_rule(finding.get("rule_id")):
        return None
    if extract_taint_path is None or not target_dir:
        return None
    try:
        t = extract_taint_path(dict(finding), target_dir)
    except Exception:  # noqa: BLE001 - best-effort enrichment
        return None
    if not t.get("available"):
        return None
    t["provenance"] = "deterministic"
    return t


def finding_fingerprint(f):
    """Stable identity across rescans (line-insensitive), identical to
    api/scheduler.py and reports/sarif.py: sha256(tool|rule|file|message)."""
    import hashlib
    raw = "|".join(str(f.get(k) or "") for k in
                   ("tool", "rule_id", "file", "message"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:32]


def verification_section(findings, prev_findings, prev_scan_id=None):
    """Post-fix verification from rescan diff. No baseline -> every
    finding is not_verified (never claimed fixed)."""
    if prev_findings is None:
        return {"status": "not_verified",
                "baseline_scan_id": None,
                "counts": {"new": 0, "persisting": 0, "fixed": 0,
                           "not_verified": len(findings)},
                "fixed": [],
                "note": "No previous scan of this target — fix status "
                        "cannot be verified until a rescan is compared.",
                "provenance": "deterministic"}
    prev_by_fp = {}
    for f in prev_findings:
        prev_by_fp.setdefault(finding_fingerprint(f), f)
    cur_fps = {finding_fingerprint(f) for f in findings}
    fixed = [{"finding_id": f.get("id"), "tool": f.get("tool"),
              "rule_id": f.get("rule_id"), "severity": f.get("severity"),
              "file": f.get("file"), "line": f.get("line"),
              "message": f.get("message")}
             for fp, f in sorted(prev_by_fp.items()) if fp not in cur_fps]
    new_n = sum(1 for f in findings
                if finding_fingerprint(f) not in prev_by_fp)
    return {"status": "compared",
            "baseline_scan_id": prev_scan_id,
            "counts": {"new": new_n,
                       "persisting": len(findings) - new_n,
                       "fixed": len(fixed), "not_verified": 0},
            "fixed": fixed,
            "note": "Fixed = present in the baseline scan and absent in "
                    "this scan (fingerprint match, line-insensitive). "
                    "Absence is rescan evidence, not proof the root "
                    "cause is gone — human verification still applies.",
            "provenance": "deterministic"}


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

def build_report(scan, findings, prev=None, target_dir=None,
                 generated_at=None, prev_findings=None):
    """Build the five-section report dict. Raises ReportError if the
    honesty appendix cannot be completed."""
    scan_id = (scan or {}).get("id")
    target = (scan or {}).get("target_name")
    if not scan_id or not target:
        raise ReportError("refusing: scan id/target missing — "
                          "a report without scope is dishonest")

    findings = _ordered(list(findings or []))
    counts = {"error": 0, "warning": 0, "medium": 0, "note": 0}
    for f in findings:
        counts[f.get("severity") or "warning"] = \
            counts.get(f.get("severity") or "warning", 0) + 1
    det_errors = sum(1 for f in findings if _is_error(f))
    ai_confirmed_errors = sum(1 for f in findings
                              if _is_error(f) and _ai_confirmed(f))

    # --- 1. executive ----------------------------------------------------
    # Top risks by contextual risk score (findings are already
    # risk-ordered), not merely the first criticals encountered.
    top3 = []
    for f in findings[:3]:
        ai = f.get("ai_verdict") not in (None, "", "skipped")
        top3.append({
            "finding_id": f.get("id"), "file": f.get("file"),
            "line": f.get("line"), "message": f.get("message"),
            "severity": f.get("severity"),
            "risk": _risk_of(f),
            "provenance": "ai" if ai else "deterministic",
            "confidence": f.get("ai_confidence"),
        })
    if prev and prev.get("counts"):
        delta = {"prev_scan_id": prev.get("scan_id"),
                 "prev_finished_at": prev.get("finished_at"),
                 "error": counts["error"] - prev["counts"].get("error", 0),
                 "warning": counts["warning"] - prev["counts"].get("warning", 0),
                 "medium": counts["medium"] - prev["counts"].get("medium", 0),
                 "note": counts["note"] - prev["counts"].get("note", 0),
                 "grade": {"prev": prev.get("grade"),
                           "now": _grade(det_errors)},
                 "provenance": "deterministic"}
    else:
        delta = {"baseline": "first scan of this target — no previous report",
                 "provenance": "deterministic"}
    executive = {
        "grade": _grade(det_errors),
        "grade_basis": (f"{det_errors} deterministic error(s); the grade "
                        "counts engine-reported errors only — AI verdicts "
                        "are supplementary opinion, not grade inputs"),
        "counts": counts,
        "deterministic_errors": det_errors,
        "ai_confirmed_errors": ai_confirmed_errors,
        "total_findings": len(findings),
        "affected_files": len({f.get("file") for f in findings
                               if f.get("file")}),
        "delta": delta,
        "top_risks": top3,
        "provenance": "deterministic",
    }

    # --- 2. findings ------------------------------------------------------
    verification = verification_section(
        findings, prev_findings,
        (prev or {}).get("scan_id") if prev else None)
    prev_fps = ({finding_fingerprint(f) for f in prev_findings}
                if prev_findings is not None else None)
    traced = 0
    detail = []
    for f in findings:
        comp = lookup_compliance(f.get("rule_id"), f.get("tool"))
        trace = _taint_trace(f, target_dir)
        traced += 1 if trace else 0
        ai = f.get("ai_verdict") not in (None, "", "skipped")
        entry = {
            "finding_id": f.get("id"), "severity": f.get("severity"),
            "tool": f.get("tool"), "rule_id": f.get("rule_id"),
            "message": f.get("message"), "file": f.get("file"),
            "line": f.get("line"),
            "ai": {"verdict": f.get("ai_verdict"),
                   "confidence": f.get("ai_confidence"),
                   "explanation": f.get("ai_explanation"),
                   "provenance": "ai" if ai else "not-reviewed"},
            "compliance": comp or {"unmapped": True,
                                   "map_version":
                                   compliance_map().get("version"),
                                   "provenance": "deterministic"},
            "risk": _risk_of(f),
            "evidence": {"tool": f.get("tool"),
                         "rule_id": f.get("rule_id"),
                         "file": f.get("file"), "line": f.get("line"),
                         "end_line": f.get("end_line") or f.get("line"),
                         "col": f.get("col"),
                         "message": f.get("message"),
                         # Limited excerpt, secret-masked before storage
                         # (scanner/evidence.py); None for findings from
                         # scans that predate evidence retention.
                         "snippet": f.get("snippet"),
                         "snippet_start_line": f.get("snippet_start_line"),
                         "source": "engine finding (stored); snippet is a "
                                   "limited excerpt masked before storage, "
                                   "never the full file",
                         "provenance": "deterministic"},
            "verification_status": (
                "not_verified" if prev_fps is None else
                "persisting" if finding_fingerprint(f) in prev_fps
                else "new"),
            "taint_trace": trace,
            "fix": ({"diff": f.get("fix_diff"),
                     "explanation": f.get("fix_explanation"),
                     "confidence": f.get("fix_confidence"),
                     "caveats": f.get("fix_caveats"),
                     "provenance": "ai"}
                    if f.get("fix_diff") else None),
        }
        detail.append(entry)

    # --- 3. honesty (mandatory, fail-closed) -------------------------------
    import json as _json
    engines = None
    try:
        engines = _json.loads(scan.get("engines_json") or "null")
    except Exception:  # noqa: BLE001
        engines = None
    if isinstance(engines, dict):  # tasks.py records a {name: version} dict
        engines = [{"name": k, "version": v} for k, v in engines.items()]
    if not isinstance(engines, list):
        engines = None
    ai_reviewed = sum(1 for f in findings
                      if f.get("ai_verdict") not in (None, "", "skipped"))
    sca_n = sum(1 for f in findings if f.get("tool") == "osv")
    with_fix = sum(1 for f in findings if f.get("fix_diff"))
    not_covered = []
    if sca_n:
        not_covered.append(f"SCA: {sca_n} dependency finding(s) recorded")
    else:
        not_covered.append("SCA: no dependency findings recorded — "
                           "manifests absent or SCA skipped for this scan")
    if ai_reviewed < len(findings):
        not_covered.append(
            f"AI review: {ai_reviewed}/{len(findings)} findings reviewed — "
            "unreviewed findings are still counted in the deterministic "
            "grade; AI confirmation is supplementary opinion only")
    else:
        not_covered.append(f"AI review: all {len(findings)} findings reviewed")
    taint_total = sum(1 for f in findings
                      if _is_taint_rule(f.get("rule_id")))
    if taint_total and not target_dir:
        not_covered.append(
            f"Taint traces: sources unavailable ({taint_total} taint "
            "finding(s)) — cleaned up per zero-retention policy")
    elif taint_total:
        not_covered.append(f"Taint traces: {traced}/{taint_total} attached")
    if not engines:
        not_covered.append("Engine versions: not recorded for this scan "
                           "(predates engine-version logging)")
    honesty = {
        "scope": {"scan_id": scan_id, "target": target,
                  "finished_at": scan.get("finished_at"),
                  "report_version": REPORT_VERSION},
        "engines": engines or [{"name": n, "version": "not recorded"}
                               for n in ("semgrep", "gitleaks",
                                         "braimsec-taint-rules")],
        "coverage": {"total": len(findings), "ai_reviewed": ai_reviewed,
                     "deterministic_errors": det_errors,
                     "ai_confirmed_errors": ai_confirmed_errors,
                     "with_fix": with_fix, "sca_findings": sca_n,
                     "taint_traced": traced},
        "not_covered": not_covered,
        "limitations": list(KNOWN_LIMITATIONS),
        "provenance": "deterministic",
    }
    if not honesty["not_covered"] or not honesty["limitations"]:
        raise ReportError("refusing: honesty appendix incomplete")

    # --- 4. compliance rollup ---------------------------------------------
    by_owasp, by_soc2, by_iso, by_wstg, unmapped = {}, {}, {}, {}, 0
    for f in findings:
        comp = lookup_compliance(f.get("rule_id"), f.get("tool"))
        if comp and comp.get("owasp"):
            code = comp["owasp"]["code"]
            by_owasp[code] = by_owasp.get(code, 0) + 1
            if comp.get("soc2"):
                scode = comp["soc2"]["code"]
                by_soc2[scode] = by_soc2.get(scode, 0) + 1
            if comp.get("iso"):
                icode = comp["iso"]["code"]
                by_iso[icode] = by_iso.get(icode, 0) + 1
            if comp.get("wstg"):
                wcode = comp["wstg"]["id"]
                by_wstg[wcode] = by_wstg.get(wcode, 0) + 1
        else:
            unmapped += 1
    compliance = {"by_owasp": by_owasp, "by_soc2": by_soc2, "by_iso": by_iso,
                  "by_wstg": by_wstg,
                  "reference_disclaimer": REFERENCE_DISCLAIMER,
                  "unmapped": unmapped,
                  "map_version": compliance_map().get("version"),
                  "provenance": "deterministic"}

    # --- 5. fix plan -------------------------------------------------------
    quick, arch = [], []
    for f in findings:
        item = {"finding_id": f.get("id"), "file": f.get("file"),
                "line": f.get("line"), "severity": f.get("severity"),
                "message": f.get("message"),
                "confidence": f.get("fix_confidence"),
                "caveats": f.get("fix_caveats"),
                "provenance": "ai"}
        if f.get("fix_diff") and (f.get("fix_confidence") or 0) >= 0.7:
            item["effort"] = "quick-win"
            quick.append(item)
        else:
            item["effort"] = "architectural" if f.get("severity") == "error" \
                else "review"
            arch.append(item)
    fix_plan = {"quick_wins": quick, "architectural": arch,
                "provenance": "deterministic"}

    return {
        "meta": {"report_version": REPORT_VERSION, "scan_id": scan_id,
                 "target": target, "generated_at": generated_at,
                 "provenance": "deterministic"},
        "executive": executive,
        "findings": detail,
        "honesty": honesty,
        "compliance": compliance,
        "verification": verification,
        "fix_plan": fix_plan,
    }
