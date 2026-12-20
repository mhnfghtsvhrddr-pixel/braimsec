"""Tests for the integrated security overview (GET /api/security/overview).

- per project/target: latest completed scan, severity counters folded
  to critical/high/medium/low (error/warning/note + SCA vocabulary)
- changes vs the previous completed scan (new/fixed/persisting by the
  stable fingerprint), fix_state and real triage states
- trend series + recent scans; registered project with no scans is an
  honest empty row (latest_scan null, no invented counters)
- isolation: org-scoped, project-scoped keys, master key sees the
  owner org only; 401 without a key; viewer may read
"""
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest

# New test module: setdefault only (test_async_queue.py pins these first
# in the unified run — see AGENTS.md).
_tmp = tempfile.mkdtemp(prefix="braimsec-test-secov-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-secov-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from billing import (OWNER_ORG_ID, create_org, create_project,  # noqa: E402
                     ensure_owner_org, provision_key, seed_plans)
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
MASTER = os.environ["BRAIMSEC_API_KEY"]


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
    ensure_owner_org()
    uid = _uid()
    org = create_org(f"SecOvCo_{uid}", plan="free")
    other = create_org(f"SecOvOther_{uid}", plan="free")
    admin = provision_key(org, "s-admin", actor="owner", role="admin")
    viewer = provision_key(org, "s-viewer", actor="owner", role="viewer")
    o_member = provision_key(other, "o-member", actor="owner",
                             role="member")
    p1 = create_project(org, f"Proj1_{uid}", actor="owner")
    p2 = create_project(org, f"Proj2_{uid}", actor="owner")
    p_empty = create_project(org, f"ProjEmpty_{uid}", actor="owner")
    scoped = provision_key(org, "s-scoped", actor="owner", role="member",
                           project_id=p1)
    c = {"org": org, "other": other, "admin": admin, "viewer": viewer,
         "o_member": o_member, "p1": p1, "p2": p2, "p_empty": p_empty,
         "scoped": scoped, "uid": uid}
    yield c
    # Clean every shared-table row this module inserted.
    db = get_db()
    try:
        db.execute(
            "DELETE FROM finding_triage WHERE finding_id IN"
            " (SELECT id FROM findings WHERE scan_id LIKE ?)",
            (f"%{uid}%",))
        db.execute("DELETE FROM findings WHERE scan_id LIKE ?",
                   (f"%{uid}%",))
        db.execute("DELETE FROM scans WHERE org_id IN (?,?) OR id LIKE ?",
                   (org, other, f"%{uid}%"))
        for table in ("api_keys", "projects", "subscriptions",
                      "usage_ledger", "audit_log"):
            db.execute(f"DELETE FROM {table} WHERE org_id IN (?,?)",
                       (org, other))
        db.execute("DELETE FROM organizations WHERE id IN (?,?)",
                   (org, other))
        db.commit()
    finally:
        db.close()


def _mk_scan(org, scan_id, days_ago, status, findings, project_id=None,
             target="api"):
    """findings: list of (tool, rule_id, severity, message, file)."""
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, project_id, target_name,"
            " status, created_at, finished_at, total_findings)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, org, project_id, target, status, _ts(days_ago),
             _ts(days_ago) if status == "done" else None, len(findings)))
        ids = []
        for tool, rule, sev, msg, f in findings:
            cur = db.execute(
                "INSERT INTO findings (scan_id, tool, rule_id, severity,"
                " message, file, line, col) VALUES (?,?,?,?,?,?,?,?)",
                (scan_id, tool, rule, sev, msg, f, 10, 1))
            ids.append(cur.lastrowid)
        db.commit()
        return ids
    finally:
        db.close()


def _get(c, key=None, qs=""):
    return c.get(f"/api/security/overview{qs}",
                 headers=_h(key) if key else {})


def _row(data, project_id):
    rows = [p for p in data["projects"]
            if p["project_id"] == project_id]
    assert len(rows) == 1, rows
    return rows[0]


A = ("semgrep", "r-a", "error", "msg-a", "a.py")      # -> critical
B = ("semgrep", "r-b", "warning", "msg-b", "b.py")    # -> high
C = ("gitleaks", "r-c", "note", "msg-c", "c.py")      # -> low
D = ("sca", "r-d", "medium", "msg-d", "d.lock")       # -> medium
E = ("sca", "r-e", "high", "msg-e", "e.lock")         # -> high


def test_counters_diff_fix_state_and_triage(ctx):
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"so1_{uid}", 10, "done", [A, B, C],
             project_id=ctx["p1"])
    ids = _mk_scan(ctx["org"], f"so2_{uid}", 1, "done", [A, D, E],
                   project_id=ctx["p1"])
    db = get_db()
    db.execute(
        "INSERT INTO finding_triage (finding_id, status, updated_at)"
        " VALUES (?,?,?)", (ids[0], "in_progress", _ts(0)))
    db.commit()
    db.close()
    r = _get(TestClient(main.app), ctx["admin"])
    assert r.status_code == 200, r.text
    data = r.json()
    row = _row(data, ctx["p1"])
    assert row["scan_count"] == 2 and row["done_count"] == 2
    assert row["latest_scan"]["id"] == f"so2_{uid}"
    assert row["latest_scan"]["total"] == 3
    assert row["latest_scan"]["by_severity"] == {
        "critical": 1, "high": 1, "medium": 1, "low": 0}
    ch = row["changes"]
    assert ch["new"] == 2 and ch["fixed"] == 2 and ch["persisting"] == 1
    assert ch["fix_rate"] == round(2 / 3, 3)
    assert ch["new_by_severity"] == {
        "critical": 0, "high": 1, "medium": 1, "low": 0}
    assert ch["fixed_by_severity"] == {
        "critical": 0, "high": 1, "medium": 0, "low": 1}
    assert ch["previous_scan_id"] == f"so1_{uid}"
    assert row["fix_state"] == "stable"  # 3 findings before and after
    assert row["triage"]["in_progress"] == 1
    assert row["triage"]["open"] == 2
    s = data["summary"]
    assert s["scans_total"] == 2 and s["scans_done"] == 2
    assert s["open_findings"] == 3
    assert s["by_severity"] == row["latest_scan"]["by_severity"]
    assert s["changes"] == {"new": 2, "fixed": 2, "persisting": 1,
                            "compared_projects": 1}
    # trend chronological, recent newest first
    assert [p["id"] for p in data["trend"]] == \
        [f"so1_{uid}", f"so2_{uid}"]
    assert [p["id"] for p in data["recent_scans"]] == \
        [f"so2_{uid}", f"so1_{uid}"]


def test_improving_clean_and_empty_project(ctx):
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"si1_{uid}", 5, "done", [A, B],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"si2_{uid}", 1, "done", [A],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"sc1_{uid}", 2, "done", [],
             project_id=ctx["p2"], target="web")
    r = _get(TestClient(main.app), ctx["viewer"])  # viewer may read
    assert r.status_code == 200, r.text
    data = r.json()
    assert _row(data, ctx["p1"])["fix_state"] == "improving"
    clean = _row(data, ctx["p2"])
    assert clean["fix_state"] == "clean"
    assert clean["latest_scan"]["total"] == 0
    assert clean["changes"] is None  # only one completed scan
    empty = _row(data, ctx["p_empty"])
    assert empty["latest_scan"] is None
    assert empty["latest_any_scan"] is None
    assert empty["changes"] is None and empty["triage"] is None
    assert empty["fix_state"] == "insufficient"
    assert empty["scan_count"] == 0


def test_non_done_scans_do_not_drive_counters(ctx):
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"sn1_{uid}", 3, "done", [A],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"sn2_{uid}", 0, "running", [],
             project_id=ctx["p1"])
    data = _get(TestClient(main.app), ctx["admin"]).json()
    row = _row(data, ctx["p1"])
    assert row["latest_scan"]["id"] == f"sn1_{uid}"
    assert row["latest_any_scan"]["id"] == f"sn2_{uid}"
    assert row["latest_any_scan"]["by_severity"] is None
    assert data["summary"]["open_findings"] == 1
    assert [p["id"] for p in data["trend"]] == [f"sn1_{uid}"]


def test_org_and_project_isolation(ctx):
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"sx1_{uid}", 2, "done", [A],
             project_id=ctx["p1"])
    _mk_scan(ctx["org"], f"sx2_{uid}", 1, "done", [A, B],
             project_id=ctx["p2"], target="web")
    _mk_scan(ctx["other"], f"sx3_{uid}", 1, "done", [A, B, C],
             target="secret-target")
    c = TestClient(main.app)
    mine = _get(c, ctx["admin"]).json()
    targets = {p["target_name"] for p in mine["projects"]}
    assert "secret-target" not in targets
    assert mine["summary"]["scans_total"] == 2
    theirs = _get(c, ctx["o_member"]).json()
    assert theirs["summary"]["scans_total"] == 1
    assert theirs["summary"]["open_findings"] == 3
    scoped = _get(c, ctx["scoped"]).json()
    assert [p["project_id"] for p in scoped["projects"]] == [ctx["p1"]]
    assert scoped["summary"]["scans_total"] == 1
    assert scoped["summary"]["open_findings"] == 1


def test_master_key_sees_owner_org_only(ctx):
    uid = ctx["uid"]
    _mk_scan(ctx["org"], f"sm1_{uid}", 1, "done", [A],
             project_id=ctx["p1"])
    _mk_scan(OWNER_ORG_ID, f"sm2_{uid}", 1, "done", [B],
             target=f"owner-target-{uid}")
    data = _get(TestClient(main.app), MASTER).json()
    ids = {p["id"] for p in data["recent_scans"]}
    assert f"sm2_{uid}" in ids
    assert f"sm1_{uid}" not in ids


def test_401_without_key_and_bad_trend_limit(ctx):
    c = TestClient(main.app)
    assert _get(c).status_code == 401
    assert _get(c, "not-a-real-key").status_code == 401
    assert _get(c, ctx["admin"], "?trend_limit=0").status_code == 400
    assert _get(c, ctx["admin"], "?trend_limit=51").status_code == 400
    r = _get(c, ctx["admin"], "?trend_limit=1")
    assert r.status_code == 200, r.text
