"""Tests for main-dashboard password login (api/dashboard_auth.py).

- one-time setup token sets the password (30 min, consumed on use);
  resetting requires the master key and revokes sessions
- login issues an 8 h session; wrong password / rate limit enforced
- session is READ-ONLY for the owner org: GET security overview and
  dashboard reads pass, every write and non-allow-listed read 401s
- separate from the analytics password/session
"""
import os
import sys
import tempfile
from datetime import datetime, timedelta, timezone

import pytest

# New test module: setdefault only (test_async_queue.py pins these first
# in the unified run — see AGENTS.md).
_tmp = tempfile.mkdtemp(prefix="braimsec-test-dashpw-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-dashpw-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import dashboard_auth as dashauth  # noqa: E402
import main  # noqa: E402
from billing import ensure_owner_org, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()
MASTER = os.environ["BRAIMSEC_API_KEY"]
client = TestClient(main.app)
PW = "correct horse battery"


def _wipe():
    db = get_db()
    try:
        db.execute("DELETE FROM dashboard_sessions")
        db.execute("DELETE FROM dashboard_setup_tokens")
        db.execute("DELETE FROM dashboard_auth")
        db.commit()
    finally:
        db.close()


@pytest.fixture(autouse=True)
def _clean():
    main.limiter._storage.reset()
    _wipe()
    yield
    _wipe()
    main.limiter._storage.reset()


def _setup(password=PW):
    token = dashauth.create_setup_token()
    r = client.post("/api/dashboard/setup",
                    json={"token": token, "password": password})
    assert r.status_code == 200, r.text
    return token


def _login(password=PW):
    r = client.post("/api/dashboard/login", json={"password": password})
    assert r.status_code == 200, r.text
    return r.json()["session"]


def _sess(session):
    return {"X-Dashboard-Session": session}


def test_setup_then_login_reads_security_overview():
    _setup()
    session = _login()
    r = client.get("/api/security/overview", headers=_sess(session))
    assert r.status_code == 200, r.text
    assert "summary" in r.json()
    # Other allow-listed dashboard reads pass too.
    for path in ("/api/scans", "/api/projects", "/api/me",
                 "/api/subscription", "/api/usage", "/api/certificates"):
        r = client.get(path, headers=_sess(session))
        assert r.status_code == 200, (path, r.text)


def test_overview_without_auth_still_401():
    assert client.get("/api/security/overview").status_code == 401
    r = client.get("/api/security/overview",
                   headers=_sess("not-a-real-session"))
    assert r.status_code == 401


def test_session_cannot_write_or_read_keys():
    _setup()
    session = _login()
    for method, path in (("POST", "/api/keys"),
                         ("POST", "/api/scans"),
                         ("POST", "/api/projects"),
                         ("DELETE", "/api/account"),
                         ("POST", "/api/subscription/cancel"),
                         ("PATCH", "/api/findings/1/triage")):
        r = client.request(method, path, headers=_sess(session),
                           json={})
        assert r.status_code == 401, (method, path, r.status_code)
    # Key management and the analytics summary are not allow-listed.
    assert client.get("/api/keys",
                      headers=_sess(session)).status_code == 401
    assert client.get("/api/analytics/summary",
                      headers=_sess(session)).status_code == 401


def test_wrong_password_and_short_password():
    token = dashauth.create_setup_token()
    r = client.post("/api/dashboard/setup",
                    json={"token": token, "password": "short"})
    assert r.status_code == 400
    _setup()
    r = client.post("/api/dashboard/login", json={"password": "wrong-pw"})
    assert r.status_code == 401


def test_setup_token_single_use_and_expiry():
    token = _setup()
    r = client.post("/api/dashboard/setup",
                    json={"token": token, "password": "another-password"},
                    headers={"X-API-Key": MASTER})
    assert r.status_code == 401  # consumed
    old = dashauth.create_setup_token(
        now=datetime.now(timezone.utc) - timedelta(minutes=31))
    r = client.post("/api/dashboard/setup",
                    json={"token": old, "password": "another-password"},
                    headers={"X-API-Key": MASTER})
    assert r.status_code == 401  # expired


def test_reset_requires_master_and_revokes_sessions():
    _setup()
    session = _login()
    token = dashauth.create_setup_token()
    r = client.post("/api/dashboard/setup",
                    json={"token": token, "password": "new-password-1"})
    assert r.status_code == 409  # no master key
    r = client.post("/api/dashboard/setup",
                    json={"token": token, "password": "new-password-1"},
                    headers={"X-API-Key": MASTER})
    assert r.status_code == 200, r.text
    # Old session revoked, old password dead, new password works.
    assert client.get("/api/security/overview",
                      headers=_sess(session)).status_code == 401
    assert client.post("/api/dashboard/login",
                       json={"password": PW}).status_code == 401
    _login("new-password-1")


def test_login_rate_limit():
    _setup()
    codes = [client.post("/api/dashboard/login",
                         json={"password": "wrong-pw"}).status_code
             for _ in range(6)]
    assert codes[:5] == [401] * 5
    assert codes[5] == 429


def test_logout_revokes_session():
    _setup()
    session = _login()
    r = client.post("/api/dashboard/logout", headers=_sess(session))
    assert r.status_code == 200
    assert client.get("/api/security/overview",
                      headers=_sess(session)).status_code == 401


def test_setup_page_served():
    r = client.get("/dashboard/setup?token=whatever")
    assert r.status_code == 200
    assert "إعداد كلمة سر اللوحة" in r.text
    assert "/api/dashboard/setup" in r.text


def test_read_allowed_allowlist():
    assert dashauth.read_allowed("GET", "/api/security/overview")
    assert dashauth.read_allowed("GET", "/api/scans/abc/results")
    assert not dashauth.read_allowed("POST", "/api/security/overview")
    assert not dashauth.read_allowed("GET", "/api/keys")
    assert not dashauth.read_allowed("GET", "/api/analytics/summary")
    assert not dashauth.read_allowed("GET", "/api/scansx")
