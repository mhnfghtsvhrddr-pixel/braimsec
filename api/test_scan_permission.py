"""Scan permission confirmation (2026-12-21): manual/trial scan creation
requires permission_confirmed=true — the caller confirms they own the
repo/target or have permission to scan it. Automatic flows (VCS
webhook/PR scans of owner-linked repos, scheduled runs, rescans of an
already-confirmed scan) are exempt and must keep working.
"""
import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

# New test module: setdefault only (test_async_queue.py pins these first
# in the unified run — see AGENTS.md).
_tmp = tempfile.mkdtemp(prefix="braimsec-test-perm-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-perm-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import vcs  # noqa: E402
from billing import seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
client = TestClient(main.app)
MASTER = {"x-api-key": main.API_KEY}


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


@pytest.fixture(autouse=True)
def _stub_git_and_queue(monkeypatch):
    def fake_clone(url, dest_dir, timeout=120):
        os.makedirs(dest_dir, exist_ok=True)
        Path(dest_dir, "app.py").write_text("print('hello')\n")
        return "a" * 40

    monkeypatch.setattr(vcs, "validate_repo_url",
                        lambda url: url.rstrip("/"))
    monkeypatch.setattr(vcs, "clone_public_repo", fake_clone)
    monkeypatch.setattr(main, "enqueue_scan", lambda *a, **k: "inline")


@pytest.fixture(autouse=True)
def _clean_rows():
    yield
    db = get_db()
    try:
        db.execute("DELETE FROM trial_scans WHERE repo_url LIKE"
                   " 'https://github.com/permtest/%'")
        db.execute("DELETE FROM scans WHERE target_name LIKE"
                   " 'github.com/permtest/%'"
                   " OR target_name LIKE 'pytest-perm-%'")
        db.execute("DELETE FROM schedules WHERE name LIKE 'permtest-%'")
        db.commit()
    finally:
        db.close()


def _target():
    d = Path(main.SCAN_ROOT) / f"pytest-perm-{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "a.py").write_text("x = 1\n")
    return str(d)


def _count(sql, params=()):
    db = get_db()
    try:
        return db.execute(sql, params).fetchone()["c"]
    finally:
        db.close()


def test_trial_scan_rejected_without_confirmation():
    before = _count("SELECT COUNT(*) AS c FROM trial_scans")
    for data in ({"repo_url": "https://github.com/permtest/widgets"},
                 {"repo_url": "https://github.com/permtest/widgets",
                  "permission_confirmed": "false"},
                 {"repo_url": "https://github.com/permtest/widgets",
                  "permission_confirmed": "maybe"}):
        r = client.post("/api/trial/scans", data=data)
        assert r.status_code == 400, r.text
        assert "permission_confirmed=true" in r.json()["detail"]
        assert "إذن بفحصه" in r.json()["detail"]  # AR + EN error
    # Nothing cloned/queued, no daily-cap ledger row consumed.
    assert _count("SELECT COUNT(*) AS c FROM trial_scans") == before


def test_trial_scan_accepted_with_confirmation():
    r = client.post("/api/trial/scans",
                    data={"repo_url": "https://github.com/permtest/widgets",
                          "permission_confirmed": "true"})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "queued"


def test_manual_scan_rejected_without_confirmation():
    target = _target()
    name = Path(target).name
    r = client.post("/api/scans", headers=MASTER,
                    data={"target_path": target})
    assert r.status_code == 400, r.text
    assert "permission_confirmed=true" in r.json()["detail"]
    assert _count("SELECT COUNT(*) AS c FROM scans WHERE target_name=?",
                  (name,)) == 0


def test_manual_scan_accepted_and_rescan_exempt():
    target = _target()
    r = client.post("/api/scans", headers=MASTER,
                    data={"target_path": target,
                          "permission_confirmed": "true"})
    assert r.status_code == 200, r.text
    scan_id = r.json()["scan_id"]
    # Rescan repeats an already-confirmed target: no field needed.
    r = client.post(f"/api/scans/{scan_id}/rescan", headers=MASTER)
    assert r.status_code == 200, r.text


def test_schedule_creation_requires_confirmation():
    body = {"name": f"permtest-{uuid.uuid4().hex[:6]}",
            "target_path": _target(), "frequency": "daily",
            "run_time": "02:00", "timezone": "UTC",
            "alert_severity": "warning", "webhook_url": ""}
    r = client.post("/api/schedules", headers=MASTER, json=body)
    assert r.status_code == 400, r.text
    assert "permission_confirmed=true" in r.json()["detail"]
    body["permission_confirmed"] = True
    r = client.post("/api/schedules", headers=MASTER, json=body)
    assert r.status_code == 200, r.text
    sid = r.json()["schedule_id"]
    # Retargeting needs a fresh confirmation; cadence edits do not.
    r = client.patch(f"/api/schedules/{sid}", headers=MASTER,
                     json={"target_path": _target()})
    assert r.status_code == 400, r.text
    r = client.patch(f"/api/schedules/{sid}", headers=MASTER,
                     json={"enabled": 0})
    assert r.status_code == 200, r.text
    assert client.delete(f"/api/schedules/{sid}",
                         headers=MASTER).status_code == 200


def test_trial_page_and_dashboard_have_checkbox():
    html = client.get("/trial").text
    assert 'id="perm"' in html and 'type="checkbox"' in html
    assert "I confirm I own this repository or have permission" in html
    assert "أؤكد أنني أملك هذا المستودع أو لديّ إذن بفحصه" in html
    assert 'permission_confirmed:"true"' in html
    dash = (Path(__file__).parent.parent / "dashboard"
            / "index.html").read_text(encoding="utf-8")
    for marker in ('id="scan-perm"', 'id="ob-perm"', 'id="sched-perm"',
                   "scanm.perm_required",
                   'fd.append("permission_confirmed", "true")'):
        assert marker in dash, marker
