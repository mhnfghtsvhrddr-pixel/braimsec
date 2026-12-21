"""Finding evidence/risk persistence + cheap load fixes.

- DB columns/migration for end_line, snippet, snippet_start_line,
  risk (JSON), cvss_vector/cvss_score, fixed_version; masked snippet.
- verify_patch called with run_tests=True from the API endpoint.
- runner-entrypoint lists the kubernetes pack.
- _engine_versions cached; verify_key last_used_at write throttled;
  /api/scans pagination; compose mem_limits.
"""
import os
import sqlite3
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-findingfields-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-findingfields-master")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import tasks  # noqa: E402
from billing import create_org, provision_key, seed_plans, verify_key  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
REPO = Path(__file__).resolve().parent.parent
_ORGS = []
_SCANS = []


@pytest.fixture(autouse=True)
def _cleanup():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()
    db = get_db()
    try:
        for scan_id in _SCANS:
            db.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
            db.execute("DELETE FROM scans WHERE id=?", (scan_id,))
        for org in _ORGS:
            db.execute("DELETE FROM api_keys WHERE org_id=?", (org,))
            db.execute("DELETE FROM subscriptions WHERE org_id=?", (org,))
            db.execute("DELETE FROM organizations WHERE id=?", (org,))
        db.commit()
    finally:
        db.close()
    _SCANS.clear(); _ORGS.clear()


def test_finding_columns_exist_and_migration_idempotent():
    init_db()  # second run must not raise (backward-compatible)
    db = get_db()
    try:
        cols = {r["name"] for r in db.execute("PRAGMA table_info(findings)")}
    finally:
        db.close()
    assert {"end_line", "snippet", "snippet_start_line", "risk",
            "cvss_vector", "cvss_score", "fixed_version"} <= cols


def test_migration_on_legacy_db(tmp_path):
    legacy = tmp_path / "legacy.db"
    conn = sqlite3.connect(legacy)
    conn.execute("CREATE TABLE findings (id INTEGER PRIMARY KEY,"
                 " scan_id TEXT, tool TEXT, rule_id TEXT, severity TEXT,"
                 " message TEXT, file TEXT, line INTEGER, col INTEGER)")
    conn.commit(); conn.close()
    import database
    old = database.DB_PATH
    database.DB_PATH = str(legacy)
    try:
        database.init_db()
        conn = sqlite3.connect(legacy)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        conn.close()
    finally:
        database.DB_PATH = old
    assert {"end_line", "snippet", "risk", "cvss_score"} <= cols


def test_evidence_values_masked_and_validated():
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    vals = tasks._finding_evidence_values({
        "end_line": "12", "snippet": f'key = "{secret}"',
        "snippet_start_line": 10,
        "risk": {"score": 87, "band": "critical", "factors": []},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8, "fixed_version": "2.0.1"})
    end_line, snippet, start, risk_json, vector, score, fixed = vals
    assert (end_line, start, score, fixed) == (12, 10, 9.8, "2.0.1")
    assert secret not in snippet            # masked before storage
    assert '"score": 87' in risk_json
    # Malformed values become NULL, never break the insert.
    vals = tasks._finding_evidence_values(
        {"end_line": "x", "cvss_score": 99, "risk": "not-json{"})
    assert vals[0] is None and vals[5] is None


def test_scan_persists_and_results_expose_fields(monkeypatch):
    org = create_org(f"FieldsCo-{uuid.uuid4().hex[:8]}", plan="pro")
    _ORGS.append(org)
    member = provision_key(org, "m", actor="owner", role="member")
    finding = {
        "tool": "osv", "rule_id": "GHSA-xxxx", "severity": "error",
        "message": "requests 2.0.0: vuln [GHSA-xxxx]. Fixed in: 2.0.1.",
        "file": "requirements.txt", "line": 3, "col": 1,
        "end_line": 3, "snippet": "requests==2.0.0",
        "snippet_start_line": 1,
        "risk": {"score": 90, "band": "critical", "factors": []},
        "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cvss_score": 9.8, "fixed_version": "2.0.1"}
    monkeypatch.setattr(tasks, "run_semgrep", lambda d, scope=None: [])
    monkeypatch.setattr(tasks, "run_gitleaks", lambda d: [])
    monkeypatch.setattr(tasks, "run_sca", lambda d: [dict(finding)])
    monkeypatch.setattr(tasks, "sandbox_mode", lambda: "off")
    scan_id = "scan-" + uuid.uuid4().hex[:12]
    _SCANS.append(scan_id)
    target = Path(main.SCAN_ROOT) / f"pytest-fields-{uuid.uuid4().hex[:8]}"
    target.mkdir(parents=True, exist_ok=True)
    (target / "requirements.txt").write_text("requests==2.0.0\n")
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, target_name, status,"
            " created_at) VALUES (?,?,?,?,?)",
            (scan_id, org, "fields", "queued",
             "2026-12-21T00:00:00+00:00"))
        db.commit()
    finally:
        db.close()
    tasks._run_scan_impl.__wrapped__ if hasattr(
        tasks._run_scan_impl, "__wrapped__") else None
    # Drive through the same impl the celery task wraps.
    impl = getattr(tasks, "_run_scan_impl", None)
    assert impl is not None
    impl(None, scan_id, str(target), None, None)
    c = TestClient(main.app)
    r = c.get(f"/api/scans/{scan_id}/results",
              headers={"x-api-key": member})
    assert r.status_code == 200, r.text
    row = r.json()[0]
    assert row["end_line"] == 3 and row["snippet"] == "requests==2.0.0"
    assert row["snippet_start_line"] == 1
    assert row["risk"]["score"] == 90       # parsed back to dict
    assert row["cvss_score"] == 9.8
    assert row["fixed_version"] == "2.0.1"
    assert row["cvss_vector"].startswith("CVSS:3.1/")


def test_patch_verify_requests_project_tests(monkeypatch):
    org = create_org(f"PatchCo-{uuid.uuid4().hex[:8]}", plan="pro")
    _ORGS.append(org)
    member = provision_key(org, "m", actor="owner", role="member")
    scan_id = "scan-" + uuid.uuid4().hex[:12]
    _SCANS.append(scan_id)
    target = Path(main.SCAN_ROOT) / f"pytest-patch-{uuid.uuid4().hex[:8]}"
    target.mkdir(parents=True, exist_ok=True)
    (target / "a.py").write_text("x = 1\n")
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, target_name, status,"
            " created_at, target_dir) VALUES (?,?,?,?,?,?)",
            (scan_id, org, "patch", "done",
             "2026-12-21T00:00:00+00:00", str(target)))
        cur = db.execute(
            "INSERT INTO findings (scan_id, tool, rule_id, severity,"
            " message, file, line, col, fix_diff)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (scan_id, "semgrep", "sql-injection", "error", "m", "a.py",
             1, 1, "--- a/a.py\n+++ b/a.py\n"))
        fid = cur.lastrowid
        db.commit()
    finally:
        db.close()
    seen = {}

    def fake_verify(finding, target_dir, diff, **kw):
        seen.update(kw)
        return {"verified": False, "tests": {"status": "not_run",
                                             "reason": "no docker"}}
    monkeypatch.setattr(main, "verify_patch", fake_verify)
    c = TestClient(main.app)
    r = c.post(f"/api/findings/{fid}/patch-verify",
               headers={"x-api-key": member})
    assert r.status_code == 200, r.text
    assert seen.get("run_tests") is True
    assert r.json()["verification"]["tests"]["status"] == "not_run"


def test_runner_entrypoint_includes_kubernetes_pack():
    src = (REPO / "deploy/docker/runner-entrypoint.py").read_text()
    assert "braimsec-kubernetes.yaml" in src
    assert 'os.environ["BRAIMSEC_K8S_RULES"]' in src
    assert (REPO / "scanner/rules/braimsec-kubernetes.yaml").exists()


def test_engine_versions_cached(monkeypatch):
    calls = []
    import subprocess
    real_run = subprocess.run

    def counting_run(*a, **k):
        calls.append(a)
        return real_run(*a, **k)
    tasks._engine_versions.cache_clear()
    monkeypatch.setattr(subprocess, "run", counting_run)
    first = tasks._engine_versions()
    n = len(calls)
    second = tasks._engine_versions()
    assert first == second and len(calls) == n  # no new subprocesses
    tasks._engine_versions.cache_clear()


def test_verify_key_last_used_write_throttled():
    org = create_org(f"KeyCo-{uuid.uuid4().hex[:8]}", plan="pro")
    _ORGS.append(org)
    raw = provision_key(org, "k", actor="owner", role="member")
    assert verify_key(raw)["org_id"] == org
    db = get_db()
    try:
        first = db.execute(
            "SELECT last_used_at FROM api_keys WHERE org_id=?",
            (org,)).fetchone()["last_used_at"]
    finally:
        db.close()
    assert first
    assert verify_key(raw)["org_id"] == org
    db = get_db()
    try:
        second = db.execute(
            "SELECT last_used_at FROM api_keys WHERE org_id=?",
            (org,)).fetchone()["last_used_at"]
        # Backdate beyond 5 minutes: next verify refreshes it.
        db.execute("UPDATE api_keys SET last_used_at=? WHERE org_id=?",
                   ("2026-12-21T00:00:00+00:00", org))
        db.commit()
    finally:
        db.close()
    assert second == first                   # no write within 5 min
    verify_key(raw)
    db = get_db()
    try:
        third = db.execute(
            "SELECT last_used_at FROM api_keys WHERE org_id=?",
            (org,)).fetchone()["last_used_at"]
    finally:
        db.close()
    assert third > "2026-12-21T00:00:00+00:00"


def test_scans_pagination():
    org = create_org(f"PageCo-{uuid.uuid4().hex[:8]}", plan="pro")
    _ORGS.append(org)
    member = provision_key(org, "m", actor="owner", role="member")
    db = get_db()
    try:
        for i in range(5):
            sid = f"scan-page-{uuid.uuid4().hex[:10]}"
            _SCANS.append(sid)
            db.execute(
                "INSERT INTO scans (id, org_id, target_name, status,"
                " created_at) VALUES (?,?,?,?,?)",
                (sid, org, f"t{i}", "done",
                 f"2026-12-21T00:0{i}:00+00:00"))
        db.commit()
    finally:
        db.close()
    c = TestClient(main.app)
    h = {"x-api-key": member}
    r = c.get("/api/scans?limit=2&offset=0", headers=h)
    assert r.status_code == 200 and len(r.json()) == 2
    assert r.headers["x-total-count"] == "5"
    r = c.get("/api/scans?limit=2&offset=4", headers=h)
    assert len(r.json()) == 1
    assert c.get("/api/scans?limit=0", headers=h).status_code == 400
    assert c.get("/api/scans?limit=501", headers=h).status_code == 400
    r = c.get("/api/scans", headers=h)      # default page covers all 5
    assert len(r.json()) == 5


def test_compose_mem_limits():
    compose = (REPO / "deploy/docker-compose.prod.yml").read_text()
    assert "mem_limit: 1g" in compose       # api
    assert "mem_limit: 2g" in compose       # worker
