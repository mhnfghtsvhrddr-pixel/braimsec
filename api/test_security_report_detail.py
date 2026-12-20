"""Tests for the rich security report backend.

- finding_detail.enrich_finding: folded severity, cause / reproduction
  / fix blocks with honest sources (stored AI diff shown as-is, no
  invented code when there is no diff, safe-verification steps only)
- GET /api/security/findings: latest completed scan per
  (project, target) grouping consistent with the overview counters,
  folded-severity + triage filters, org/project isolation, 401
- overview summary expansion: running/waiting/failed, targets,
  severity_percent, open_by_severity
- POST /api/scans/{id}/rescan: existing target_dir, VCS re-clone of
  the branch head, dedupe 409, sources-gone 409, viewer 403, foreign
  org 404, dashboard session read-only (GET findings ok, POST 401)
"""
import json
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest

# New test module: setdefault only (test_async_queue.py pins these first
# in the unified run — see AGENTS.md).
_tmp = tempfile.mkdtemp(prefix="braimsec-test-secreport-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-secreport-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import dashboard_auth as dashauth  # noqa: E402
import finding_detail  # noqa: E402
import main  # noqa: E402
import vcs  # noqa: E402
from billing import (create_org, create_project, ensure_owner_org,  # noqa: E402
                     provision_key, seed_plans)
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


def _uid():
    return uuid.uuid4().hex[:8]


def _h(key):
    return {"X-API-Key": key}


def _ts(days_ago=0):
    return (datetime.now(timezone.utc) -
            timedelta(days=days_ago)).isoformat()


@pytest.fixture()
def ctx():
    uid = _uid()
    org = create_org(f"SecRepCo_{uid}", plan="free")
    other = create_org(f"SecRepOther_{uid}", plan="free")
    c = {
        "uid": uid, "org": org, "other": other,
        "admin": provision_key(org, "r-admin", actor="owner",
                               role="admin"),
        "member": provision_key(org, "r-member", actor="owner",
                                role="member"),
        "viewer": provision_key(org, "r-viewer", actor="owner",
                                role="viewer"),
        "o_member": provision_key(other, "r-o-member", actor="owner",
                                  role="member"),
        "p1": create_project(org, f"RepP1_{uid}", actor="owner"),
        "p2": create_project(org, f"RepP2_{uid}", actor="owner"),
        "p_empty": create_project(org, f"RepEmpty_{uid}",
                                  actor="owner"),
    }
    c["scoped"] = provision_key(org, "r-scoped", actor="owner",
                                role="member", project_id=c["p1"])
    yield c
    # Clean every shared-table row this module inserted.
    db = get_db()
    try:
        db.execute(
            "DELETE FROM finding_triage WHERE finding_id IN"
            " (SELECT id FROM findings WHERE scan_id LIKE ?"
            "  OR scan_id IN (SELECT id FROM scans"
            "                 WHERE org_id IN (?,?)))",
            (f"%{uid}%", org, other))
        db.execute(
            "DELETE FROM findings WHERE scan_id LIKE ?"
            " OR scan_id IN (SELECT id FROM scans"
            "                WHERE org_id IN (?,?))",
            (f"%{uid}%", org, other))
        db.execute("DELETE FROM scans WHERE org_id IN (?,?)"
                   " OR id LIKE ?", (org, other, f"%{uid}%"))
        db.execute("DELETE FROM vcs_repos WHERE org_id IN (?,?)",
                   (org, other))
        for table in ("api_keys", "projects", "subscriptions",
                      "usage_ledger", "audit_log"):
            db.execute(f"DELETE FROM {table} WHERE org_id IN (?,?)",
                       (org, other))
        db.execute("DELETE FROM organizations WHERE id IN (?,?)",
                   (org, other))
        db.commit()
    finally:
        db.close()


_FINDING_COLS = ("tool", "rule_id", "severity", "message", "file",
                 "line", "col", "ai_verdict", "ai_confidence",
                 "ai_explanation", "ai_fix", "fix_diff",
                 "fix_explanation", "fix_confidence", "fix_caveats",
                 "fix_checks", "fix_generated_at")


def _f(rule, severity, file="a.py", line=10, **kw):
    row = {"tool": "semgrep", "rule_id": rule, "severity": severity,
           "message": f"msg-{rule}", "file": file, "line": line,
           "col": 1}
    row.update(kw)
    return row


def _mk_scan(org, scan_id, days_ago, status, findings,
             project_id=None, target="api", target_dir=None,
             vcs_repo_id=None):
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, project_id, target_name,"
            " status, created_at, finished_at, total_findings,"
            " target_dir, vcs_repo_id) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (scan_id, org, project_id, target, status, _ts(days_ago),
             _ts(days_ago) if status == "done" else None,
             len(findings), target_dir, vcs_repo_id))
        ids = []
        for finding in findings:
            cols = [c for c in _FINDING_COLS if c in finding]
            cur = db.execute(
                f"INSERT INTO findings (scan_id, {', '.join(cols)})"
                f" VALUES ({', '.join('?' * (len(cols) + 1))})",
                [scan_id] + [finding[c] for c in cols])
            ids.append(cur.lastrowid)
            if finding.get("triage"):
                db.execute(
                    "INSERT INTO finding_triage"
                    " (finding_id, status, updated_at) VALUES (?,?,?)",
                    (cur.lastrowid, finding["triage"], _ts(0)))
        db.commit()
        return ids
    finally:
        db.close()


def _mk_repo(org, repo_id, enabled=1, branch="main",
             project_id=None):
    db = get_db()
    try:
        db.execute(
            "INSERT INTO vcs_repos (id, org_id, project_id, provider,"
            " repo_url, full_name, branch, webhook_secret_hash,"
            " enabled, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (repo_id, org, project_id, "github",
             "https://github.com/acme/api", "acme/api", branch,
             "hash", enabled, _ts(0)))
        db.commit()
    finally:
        db.close()


def _scan_row(scan_id):
    db = get_db()
    try:
        row = db.execute("SELECT * FROM scans WHERE id=?",
                         (scan_id,)).fetchone()
        return dict(row) if row else None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# finding_detail: pure enrichment
# ---------------------------------------------------------------------------

def test_fold_severity_mapping():
    cases = {"error": "critical", "critical": "critical",
             "warning": "high", "high": "high", "medium": "medium",
             "note": "low", "info": "low", "low": "low",
             "ERROR": "critical", "": "low", None: "low",
             "bogus": "low"}
    for raw, expected in cases.items():
        assert finding_detail.fold_severity(raw) == expected, raw


def test_cause_sources_precedence():
    base = _f("r-x", "error", file="app/db.py", line=87)
    out = finding_detail.enrich_finding(
        {**base, "ai_explanation": "AI cause",
         "fix_explanation": "fix cause"})
    assert out["cause"] == {"text_ar": "AI cause",
                            "text_en": "AI cause",
                            "source": "ai_triage"}
    out = finding_detail.enrich_finding(
        {**base, "fix_explanation": "fix cause"})
    assert out["cause"]["source"] == "ai_fix"
    assert out["cause"]["text_en"] == "fix cause"
    out = finding_detail.enrich_finding(base)
    assert out["cause"]["source"] == "rule_message"
    for lang in ("text_ar", "text_en"):
        assert "semgrep" in out["cause"][lang]
        assert "r-x" in out["cause"][lang]
        assert "msg-r-x" in out["cause"][lang]
        assert "app/db.py" in out["cause"][lang]
    assert out["severity_folded"] == "critical"


def test_reproduction_is_safe_verification_only():
    out = finding_detail.enrich_finding(
        _f("r-sqli", "error", file="app/db.py", line=87))
    rep = out["reproduction"]
    assert rep["source"] == "safe_verification"
    assert len(rep["steps_ar"]) == len(rep["steps_en"]) >= 3
    assert "app/db.py" in rep["steps_en"][0]
    assert "87" in rep["steps_en"][0]
    joined = " ".join(rep["steps_en"]).lower()
    for banned in ("payload", "exploit", "inject", "bypass",
                   "attack"):
        assert banned not in joined
    assert "benign" in joined and "never production" in joined


def test_fix_cached_diff_shown_as_is():
    diff = "--- a/app/db.py\n+++ b/app/db.py\n@@ -1 +1 @@\n-old\n+new\n"
    out = finding_detail.enrich_finding(_f(
        "r-x", "error", fix_diff=diff, fix_explanation="Use params",
        fix_confidence=0.9, fix_caveats="check ORM",
        fix_checks=json.dumps({"applies": True, "syntax_ok": True}),
        fix_generated_at="2026-12-20T00:00:00+00:00"))
    fix = out["fix"]
    assert fix["source"] == "ai_fix_cached"
    assert fix["diff"] == diff
    assert fix["text_en"] == "Use params"
    assert fix["confidence"] == 0.9
    assert fix["caveats"] == "check ORM"
    assert fix["checks"] == {"applies": True, "syntax_ok": True}
    assert fix["generated_at"] == "2026-12-20T00:00:00+00:00"


def test_fix_ai_triage_text_without_diff():
    out = finding_detail.enrich_finding(
        _f("r-x", "warning", ai_fix="Escape the output",
           ai_confidence=0.8))
    fix = out["fix"]
    assert fix["source"] == "ai_triage"
    assert fix["text_en"] == "Escape the output"
    assert fix["diff"] is None
    # ai_confidence rates the verdict, not the fix: stays null.
    assert fix["confidence"] is None


@pytest.mark.parametrize("rule,message,needle_en", [
    ("braimsec-python-sqli", "Possible SQL injection", "parameterized"),
    ("xss-reflected", "Reflected XSS", "Encode"),
    ("hardcoded-secret", "Hardcoded API key", "rotate"),
    ("hardcoded-password", "Hardcoded password", "rotate"),
    ("weak-password-storage", "Password stored weakly", "hashed"),
    ("dangerous-eval", "Use of eval", "Never execute"),
    ("subprocess-shell", "subprocess with shell", "shell"),
    ("weak-crypto-md5", "MD5 is weak", "cryptographic"),
    ("pickle-deserialization", "Unsafe deserialization", "deserialize"),
    ("path-traversal", "Path traversal", "absolute"),
    ("ssrf-fetch", "SSRF via user URL", "allow-list"),
    ("some-other-rule", "Something odd", "general guidance"),
])
def test_fix_generic_guidance_text_only(rule, message, needle_en):
    out = finding_detail.enrich_finding(
        _f(rule, "warning", message=message))
    fix = out["fix"]
    assert fix["source"] == "generic_guidance"
    assert fix["diff"] is None
    assert needle_en in fix["text_en"]
    assert fix["text_ar"] and fix["text_ar"] != fix["text_en"]
    for text in (fix["text_ar"], fix["text_en"]):
        assert "```" not in text
        assert "def " not in text and "import " not in text


def test_generic_guidance_eval_word_boundary():
    # "retrieval" contains "eval" but is not code execution.
    out = finding_detail.enrich_finding(
        _f("retrieval-helper", "note", message="retrieval of records"))
    assert "general guidance" in out["fix"]["text_en"]


# ---------------------------------------------------------------------------
# GET /api/security/findings + overview summary expansion
# ---------------------------------------------------------------------------

def _seed_report(ctx):
    """Latest-per-group set: 4 findings, one per folded severity."""
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"rold_{uid}", 10, "done",
             [_f("r-a", "error"), _f("r-b", "warning", file="b.py")],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rnew_{uid}", 1, "done",
             [_f("r-d", "medium", file="d.lock", line=3),
              _f("r-a", "error", file="a.py", line=10,
                 triage="in_progress")],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rweb_{uid}", 2, "done",
             [_f("r-c", "note", file="c.py", line=5),
              _f("r-b", "warning", file="b.py", line=7,
                 triage="fixed")],
             project_id=ctx["p2"], target="web")
    _mk_scan(ctx["org"], f"rrun_{uid}", 0, "running", [],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rqueue_{uid}", 0, "queued", [],
             project_id=ctx["p2"], target="web")
    _mk_scan(ctx["org"], f"rfail_{uid}", 3, "failed", [],
             project_id=ctx["p1"])


def test_findings_grouping_summary_and_overview_consistency(ctx):
    _seed_report(ctx)
    uid = ctx["uid"]
    c = TestClient(main.app)
    r = c.get("/api/security/findings", headers=_h(ctx["viewer"]))
    assert r.status_code == 200, r.text
    data = r.json()
    assert set(data["scan_ids"]) == {f"rnew_{uid}", f"rweb_{uid}"}
    s = data["summary"]
    assert s["total"] == 4 and s["filtered_total"] == 4
    assert s["by_severity"] == {"critical": 1, "high": 1,
                                "medium": 1, "low": 1}
    assert s["by_triage"] == {"open": 2, "in_progress": 1,
                              "false_positive": 0, "fixed": 1,
                              "accepted_risk": 0}
    assert s["open_by_severity"] == {"critical": 1, "high": 0,
                                     "medium": 1, "low": 1}
    # Sorted severity desc, then file/line.
    assert [f["rule_id"] for f in data["findings"]] == \
        ["r-a", "r-b", "r-d", "r-c"]
    first = data["findings"][0]
    assert first["scan_id"] == f"rnew_{uid}"
    assert first["target_name"] == "api"
    assert first["project_id"] == ctx["p1"]
    assert first["severity_folded"] == "critical"
    assert first["cause"]["source"] == "rule_message"
    assert first["reproduction"]["source"] == "safe_verification"
    assert first["fix"]["source"] == "generic_guidance"

    ov = c.get("/api/security/overview",
               headers=_h(ctx["viewer"])).json()
    osum = ov["summary"]
    assert osum["by_severity"] == s["by_severity"]
    assert osum["open_findings"] == s["total"]
    assert osum["open_by_severity"] == s["open_by_severity"]
    assert osum["triage"] == s["by_triage"]
    assert osum["severity_percent"] == {"critical": 25.0,
                                        "high": 25.0, "medium": 25.0,
                                        "low": 25.0}
    assert osum["targets"] == 2
    assert osum["scans_total"] == 6 and osum["scans_done"] == 3
    assert osum["scans_running"] == 1
    assert osum["scans_waiting"] == 1
    assert osum["scans_failed"] == 1


def test_findings_filters_and_scan_id(ctx):
    _seed_report(ctx)
    uid = ctx["uid"]
    c = TestClient(main.app)
    r = c.get("/api/security/findings?severity=high",
              headers=_h(ctx["admin"])).json()
    assert [f["rule_id"] for f in r["findings"]] == ["r-b"]
    # Summary describes the full selected set, not the filtered list.
    assert r["summary"]["total"] == 4
    assert r["summary"]["filtered_total"] == 1
    r = c.get("/api/security/findings?triage_status=open",
              headers=_h(ctx["admin"])).json()
    assert [f["rule_id"] for f in r["findings"]] == ["r-d", "r-c"]
    r = c.get(f"/api/security/findings?scan_id=rold_{uid}",
              headers=_h(ctx["admin"])).json()
    assert r["scan_ids"] == [f"rold_{uid}"]
    assert r["summary"]["total"] == 2
    assert c.get("/api/security/findings?severity=error",
                 headers=_h(ctx["admin"])).status_code == 400
    assert c.get("/api/security/findings?triage_status=bogus",
                 headers=_h(ctx["admin"])).status_code == 400
    assert c.get(f"/api/security/findings?scan_id=nope_{uid}",
                 headers=_h(ctx["admin"])).status_code == 404


def test_findings_isolation_and_401(ctx):
    _seed_report(ctx)
    uid = ctx["uid"]
    _mk_scan(ctx["other"], f"rother_{uid}", 1, "done",
             [_f("r-secret", "error")], target="secret-target")
    c = TestClient(main.app)
    assert c.get("/api/security/findings").status_code == 401
    mine = c.get("/api/security/findings",
                 headers=_h(ctx["admin"])).json()
    assert all(f["rule_id"] != "r-secret" for f in mine["findings"])
    assert c.get(f"/api/security/findings?scan_id=rother_{uid}",
                 headers=_h(ctx["admin"])).status_code == 404
    theirs = c.get("/api/security/findings",
                   headers=_h(ctx["o_member"])).json()
    assert theirs["summary"]["total"] == 1
    scoped = c.get("/api/security/findings",
                   headers=_h(ctx["scoped"])).json()
    assert scoped["scan_ids"] == [f"rnew_{uid}"]
    assert scoped["summary"]["total"] == 2
    assert all(f["project_id"] == ctx["p1"]
               for f in scoped["findings"])
    assert c.get(f"/api/security/findings?scan_id=rweb_{uid}",
                 headers=_h(ctx["scoped"])).status_code == 404


def test_findings_enriched_ai_fields(ctx):
    uid = ctx["uid"]
    diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1 @@\n-old\n+new\n"
    _mk_scan(ctx["org"], f"rai_{uid}", 1, "done", [
        _f("r-sqli", "error", ai_verdict="true_positive",
           ai_explanation="User input reaches the query",
           fix_diff=diff, fix_explanation="Parameterize it",
           fix_confidence=0.9, fix_caveats="check ORM",
           fix_checks=json.dumps({"applies": True}),
           fix_generated_at=_ts(0)),
    ], project_id=ctx["p1"])
    data = TestClient(main.app).get(
        "/api/security/findings", headers=_h(ctx["admin"])).json()
    f = data["findings"][0]
    assert f["cause"] == {"text_ar": "User input reaches the query",
                          "text_en": "User input reaches the query",
                          "source": "ai_triage"}
    assert f["fix"]["source"] == "ai_fix_cached"
    assert f["fix"]["diff"] == diff
    assert f["fix"]["checks"] == {"applies": True}


def test_overview_summary_empty_org(ctx):
    data = TestClient(main.app).get(
        "/api/security/overview", headers=_h(ctx["admin"])).json()
    s = data["summary"]
    assert s["targets"] == 0
    assert s["scans_running"] == s["scans_waiting"] == \
        s["scans_failed"] == 0
    assert s["severity_percent"] == {"critical": 0.0, "high": 0.0,
                                     "medium": 0.0, "low": 0.0}
    assert s["open_by_severity"] == {"critical": 0, "high": 0,
                                     "medium": 0, "low": 0}
    findings = TestClient(main.app).get(
        "/api/security/findings", headers=_h(ctx["admin"])).json()
    assert findings["scan_ids"] == []
    assert findings["summary"]["total"] == 0
    assert findings["findings"] == []


# ---------------------------------------------------------------------------
# POST /api/scans/{id}/rescan
# ---------------------------------------------------------------------------

@pytest.fixture()
def enqueue_calls(monkeypatch):
    calls = []

    def fake_enqueue(scan_id, target_dir, cleanup_dir,
                     background_tasks=None, baseline_scan_id=None):
        calls.append({"scan_id": scan_id, "target_dir": target_dir,
                      "cleanup_dir": cleanup_dir,
                      "background_tasks": background_tasks,
                      "baseline_scan_id": baseline_scan_id})
        return "inline"

    monkeypatch.setattr(main, "enqueue_scan", fake_enqueue)
    return calls


def test_rescan_existing_target_dir(ctx, tmp_path, enqueue_calls):
    uid = ctx["uid"]
    src_dir = tmp_path / f"src-{uid}"
    src_dir.mkdir()
    (src_dir / "app.py").write_text("print('hi')\n")
    _mk_scan(ctx["org"], f"rs1_{uid}", 1, "done",
             [_f("r-a", "error")], project_id=ctx["p1"],
             target_dir=str(src_dir))
    c = TestClient(main.app)
    r = c.post(f"/api/scans/rs1_{uid}/rescan",
               headers=_h(ctx["member"]))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "queued"
    assert body["rescan_of"] == f"rs1_{uid}"
    new = _scan_row(body["scan_id"])
    assert new["org_id"] == ctx["org"]
    assert new["project_id"] == ctx["p1"]
    assert new["target_name"] == "api"
    assert new["status"] == "queued"
    assert len(enqueue_calls) == 1
    call = enqueue_calls[0]
    assert call["scan_id"] == body["scan_id"]
    assert call["target_dir"] == str(src_dir)
    assert call["cleanup_dir"] is None  # never delete the user's dir
    assert call["baseline_scan_id"] == f"rs1_{uid}"
    db = get_db()
    try:
        audit = db.execute(
            "SELECT action, resource_id FROM audit_log"
            " WHERE org_id=? AND action='scan.rescan'",
            (ctx["org"],)).fetchall()
    finally:
        db.close()
    assert [a["resource_id"] for a in audit] == [body["scan_id"]]


def test_rescan_dedupe_409(ctx, tmp_path, enqueue_calls):
    uid = ctx["uid"]
    src_dir = tmp_path / f"src-{uid}"
    src_dir.mkdir()
    _mk_scan(ctx["org"], f"rd1_{uid}", 1, "done", [],
             project_id=ctx["p1"], target_dir=str(src_dir))
    _mk_scan(ctx["org"], f"rd2_{uid}", 0, "running", [],
             project_id=ctx["p1"], target_dir=str(src_dir))
    r = TestClient(main.app).post(f"/api/scans/rd1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 409, r.text
    body = r.json()
    assert isinstance(body["detail"], str) and body["detail"]
    assert body["existing_scan_id"] == f"rd2_{uid}"
    assert enqueue_calls == []


def test_rescan_running_source_itself_not_deduped(ctx, tmp_path,
                                                  enqueue_calls):
    uid = ctx["uid"]
    src_dir = tmp_path / f"src-{uid}"
    src_dir.mkdir()
    _mk_scan(ctx["org"], f"rr1_{uid}", 0, "running", [],
             project_id=ctx["p1"], target_dir=str(src_dir))
    r = TestClient(main.app).post(f"/api/scans/rr1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 200, r.text
    # Source not done: no baseline.
    assert enqueue_calls[0]["baseline_scan_id"] is None


def test_rescan_sources_gone_409(ctx, enqueue_calls):
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"rg1_{uid}", 1, "done", [],
             project_id=ctx["p1"],
             target_dir=f"/nonexistent/braimsec-{uid}")
    r = TestClient(main.app).post(f"/api/scans/rg1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "sources_unavailable"
    assert "re-upload" in r.json()["detail"]
    assert enqueue_calls == []


def test_rescan_vcs_reclone_branch_head(ctx, monkeypatch,
                                         enqueue_calls):
    uid = ctx["uid"]
    _mk_repo(ctx["org"], f"repo_{uid}", enabled=1, branch="develop",
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rv1_{uid}", 1, "done", [],
             project_id=ctx["p1"],
             target_dir=f"/nonexistent/braimsec-{uid}",
             vcs_repo_id=f"repo_{uid}")
    clone_calls = []

    def fake_clone(repo_url, branch, sha, dest):
        clone_calls.append((repo_url, branch, sha, dest))
        os.makedirs(dest, exist_ok=True)
        return "a" * 40

    monkeypatch.setattr(vcs, "clone_repo", fake_clone)
    r = TestClient(main.app).post(f"/api/scans/rv1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["rescan_of"] == f"rv1_{uid}"
    # TestClient runs background tasks before returning.
    assert len(clone_calls) == 1
    repo_url, branch, sha, dest = clone_calls[0]
    assert repo_url == "https://github.com/acme/api"
    assert branch == "develop" and sha == "develop"
    assert dest.endswith(os.path.join("vcs-rescan", body["scan_id"],
                                      "src"))
    new = _scan_row(body["scan_id"])
    assert new["target_name"] == "api"  # same diff group as source
    assert new["project_id"] == ctx["p1"]
    assert new["vcs_repo_id"] == f"repo_{uid}"
    assert new["target_dir"] == dest
    assert new["commit_sha"] == "a" * 40
    assert len(enqueue_calls) == 1
    call = enqueue_calls[0]
    assert call["target_dir"] == dest
    assert call["cleanup_dir"] == os.path.dirname(dest)
    assert call["background_tasks"] is None
    assert call["baseline_scan_id"] == f"rv1_{uid}"


def test_rescan_vcs_clone_failure_marks_failed(ctx, monkeypatch,
                                               enqueue_calls):
    uid = ctx["uid"]
    _mk_repo(ctx["org"], f"repo_{uid}", enabled=1,
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rf1_{uid}", 1, "done", [],
             project_id=ctx["p1"], vcs_repo_id=f"repo_{uid}")

    def failing_clone(repo_url, branch, sha, dest):
        raise RuntimeError("git failed (rc=128): not found")

    monkeypatch.setattr(vcs, "clone_repo", failing_clone)
    r = TestClient(main.app).post(f"/api/scans/rf1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 200, r.text
    new = _scan_row(r.json()["scan_id"])
    assert new["status"] == "failed"
    assert "clone failed" in new["error"]
    assert enqueue_calls == []


def test_rescan_vcs_disabled_repo_409(ctx, enqueue_calls):
    uid = ctx["uid"]
    _mk_repo(ctx["org"], f"repo_{uid}", enabled=0,
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rx1_{uid}", 1, "done", [],
             project_id=ctx["p1"], vcs_repo_id=f"repo_{uid}")
    r = TestClient(main.app).post(f"/api/scans/rx1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 409, r.text
    assert r.json()["code"] == "sources_unavailable"
    assert "disabled" in r.json()["detail"]


def test_rescan_vcs_quota_exhausted_402(ctx, monkeypatch,
                                        enqueue_calls):
    uid = ctx["uid"]
    _mk_repo(ctx["org"], f"repo_{uid}", enabled=1,
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"rq1_{uid}", 1, "done", [],
             project_id=ctx["p1"], vcs_repo_id=f"repo_{uid}")
    monkeypatch.setattr(main, "consume_scan", lambda org_id: False)
    r = TestClient(main.app).post(f"/api/scans/rq1_{uid}/rescan",
                                  headers=_h(ctx["member"]))
    assert r.status_code == 402, r.text
    assert enqueue_calls == []
    db = get_db()
    try:
        count = db.execute(
            "SELECT COUNT(*) c FROM scans WHERE org_id=?",
            (ctx["org"],)).fetchone()["c"]
    finally:
        db.close()
    assert count == 1  # no placeholder left behind


def test_rescan_viewer_403_foreign_404(ctx, tmp_path, enqueue_calls):
    uid = ctx["uid"]
    src_dir = tmp_path / f"src-{uid}"
    src_dir.mkdir()
    _mk_scan(ctx["org"], f"rp1_{uid}", 1, "done", [],
             project_id=ctx["p1"], target_dir=str(src_dir))
    _mk_scan(ctx["org"], f"rp2_{uid}", 1, "done", [],
             project_id=ctx["p2"], target="web",
             target_dir=str(src_dir))
    c = TestClient(main.app)
    assert c.post(f"/api/scans/rp1_{uid}/rescan",
                  headers=_h(ctx["viewer"])).status_code == 403
    assert c.post(f"/api/scans/rp1_{uid}/rescan",
                  headers=_h(ctx["o_member"])).status_code == 404
    assert c.post(f"/api/scans/rp2_{uid}/rescan",
                  headers=_h(ctx["scoped"])).status_code == 404
    assert c.post(f"/api/scans/rp1_{uid}/rescan").status_code == 401
    assert enqueue_calls == []


def test_dashboard_session_reads_findings_but_cannot_rescan(ctx):
    assert dashauth.read_allowed("GET", "/api/security/findings")
    assert not dashauth.read_allowed(
        "POST", "/api/scans/abc/rescan")
    c = TestClient(main.app)

    def wipe():
        db = get_db()
        try:
            db.execute("DELETE FROM dashboard_sessions")
            db.execute("DELETE FROM dashboard_setup_tokens")
            db.execute("DELETE FROM dashboard_auth")
            db.commit()
        finally:
            db.close()

    wipe()
    try:
        token = dashauth.create_setup_token()
        r = c.post("/api/dashboard/setup",
                   json={"token": token,
                         "password": "report-detail-pw"})
        assert r.status_code == 200, r.text
        r = c.post("/api/dashboard/login",
                   json={"password": "report-detail-pw"})
        assert r.status_code == 200, r.text
        headers = {"X-Dashboard-Session": r.json()["session"]}
        r = c.get("/api/security/findings", headers=headers)
        assert r.status_code == 200, r.text
        assert "summary" in r.json()
        r = c.post(f"/api/scans/whatever_{ctx['uid']}/rescan",
                   headers=headers)
        assert r.status_code == 401
    finally:
        wipe()
