"""Development-plan integration: team invites/permissions, dependency
alerts endpoints, AI-status dashboard wiring (items 1, 3, 4, 5).

Backend units are covered by test_team_invites / test_dependency_monitor
/ test_secret_masking; this file proves the HTTP + dashboard wiring:
invite -> accept -> role enforcement (viewer cannot scan/invite,
member cannot manage billing), org isolation, alert acknowledgement.
"""
import os
import sys
import tempfile
import uuid

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-devplan-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-devplan-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import dependency_monitor as depmon  # noqa: E402
import main  # noqa: E402
from billing import delete_org_data, ensure_owner_org, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()
client = TestClient(main.app)
_created_orgs = []


@pytest.fixture(autouse=True)
def _reset_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()
    while _created_orgs:
        org_id = _created_orgs.pop()
        try:
            delete_org_data(org_id)
        except Exception:  # noqa: BLE001 - cleanup best-effort
            pass


def _register():
    email = f"owner{uuid.uuid4().hex[:10]}@example.com"
    r = client.post("/api/auth/register",
                    json={"email": email, "password": "long-enough-pass-1"})
    assert r.status_code == 200, r.text
    _created_orgs.append(r.json()["user"]["org_id"])
    return {"X-API-Key": r.json()["session_token"]}


def _invite_and_accept(owner_headers, role):
    email = f"{role}{uuid.uuid4().hex[:10]}@example.com"
    r = client.post("/api/team/invites", headers=owner_headers,
                    json={"email": email, "role": role})
    assert r.status_code == 200, r.text
    assert r.json()["invite_path"].startswith("/#invite=bsi_")
    token = r.json()["token"]
    r2 = client.post("/api/team/invites/accept",
                     json={"token": token, "email": email,
                           "password": "long-enough-pass-2"})
    assert r2.status_code == 200, r2.text
    assert r2.json()["user"]["role"] == role
    # Single-use: replaying the link fails.
    r3 = client.post("/api/team/invites/accept",
                     json={"token": token, "email": email,
                           "password": "long-enough-pass-2"})
    assert r3.status_code in (404, 409), r3.text
    return {"X-API-Key": r2.json()["session_token"]}


def test_team_invite_flow_and_role_enforcement():
    owner = _register()
    member = _invite_and_accept(owner, "member")
    viewer = _invite_and_accept(owner, "viewer")

    # Members list visible inside the org.
    r = client.get("/api/team/members", headers=owner)
    assert r.status_code == 200, r.text
    roles = sorted(m["role"] for m in r.json()["members"])
    assert roles == ["member", "owner", "viewer"]

    # Viewer cannot invite, cannot start a scan.
    assert client.post("/api/team/invites", headers=viewer,
                       json={"email": "x@example.com",
                             "role": "viewer"}).status_code == 403
    assert client.post("/api/scans", headers=viewer,
                       data={"permission_confirmed": "true", "target_path": "/tmp"}).status_code == 403

    # Member cannot manage billing (owner-only) or invite admins.
    assert client.post("/api/subscription/cancel",
                       headers=member).status_code == 403
    assert client.post("/api/team/invites", headers=member,
                       json={"email": "y@example.com",
                             "role": "viewer"}).status_code == 403

    # Org isolation: another org sees only itself.
    other = _register()
    r = client.get("/api/team/members", headers=other)
    assert len(r.json()["members"]) == 1


def test_dependency_alerts_endpoint_and_ack_isolation():
    owner = _register()
    org_id = _created_orgs[-1]
    db = get_db()
    try:
        depmon.ensure_tables(db)
        cur = db.execute(
            "INSERT INTO dependency_snapshots (org_id, project_id,"
            " target_name, scan_id, created_at, updated_at, last_checked_at)"
            " VALUES (?,?,?,?,?,?,?)",
            (org_id, None, "app", "scan-x", "2026-12-20T00:00:00+00:00",
             "2026-12-20T00:00:00+00:00", "2026-12-20T00:00:00+00:00"))
        snap_id = cur.lastrowid
        cur = db.execute(
            "INSERT INTO dependency_alerts (org_id, project_id, target_name,"
            " snapshot_id, ecosystem, name, version, file, line, vuln_id,"
            " severity, summary, fixed_version, first_seen_at, last_seen_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, None, "app", snap_id, "PyPI", "requests", "2.19.0",
             "requirements.txt", 1, "GHSA-test-1", "high", "test vuln",
             "2.20.0", "2026-12-20T00:00:00+00:00",
             "2026-12-20T00:00:00+00:00"))
        alert_id = cur.lastrowid
        db.commit()
    finally:
        db.close()

    r = client.get("/api/dependency-alerts", headers=owner)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["totals"]["unacknowledged_alerts"] == 1
    assert body["alerts"][0]["name"] == "requests"
    assert body["alerts"][0]["fixed_version"] == "2.20.0"

    # Another org cannot see or ack it.
    other = _register()
    assert client.get("/api/dependency-alerts",
                      headers=other).json()["alerts"] == []
    assert client.post(f"/api/dependency-alerts/{alert_id}/ack",
                       headers=other).status_code == 404

    r = client.post(f"/api/dependency-alerts/{alert_id}/ack", headers=owner)
    assert r.status_code == 200, r.text
    assert r.json()["alert"]["acknowledged_at"]
    # Idempotent.
    assert client.post(f"/api/dependency-alerts/{alert_id}/ack",
                       headers=owner).status_code == 200


def test_dashboard_wiring_strings():
    dash = client.get("/").text
    for needle in ("team.title", "loadTeam", "createTeamInvite",
                   "dep.title", "loadDepAlerts", "ackDepAlert",
                   "ai.not_configured", "loadAiStatus",
                   "auth.invite_t", "_inviteToken",
                   "secr.dep_fixed", "secr.secret_note",
                   "fix.rescan_after"):
        assert needle in dash, needle
