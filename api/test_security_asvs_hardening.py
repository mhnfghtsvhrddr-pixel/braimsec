"""OWASP ASVS-guided hardening pass (2026-12-21).

Named test_security_* (not test_asvs_*): that would sort before
test_async_queue.py, which must pin BRAIMSEC_DB/BRAIMSEC_API_KEY for
the whole pytest session first (see AGENTS.md).

Only gaps not already covered elsewhere:
- V4: cross-org scan status/results invisibility; suspended org kills
  both API keys and user sessions.
- V2/V6: API key raw value nowhere at rest / in audit / in list
  responses; prefix-only, truncated, padded and case-flipped keys
  rejected; credential-type confusion (dashboard session as API key
  and vice versa) rejected.
- V12: _safe_extract member-level guards (traversal, absolute path,
  symlink, compression-ratio bomb, member/total/count caps, special
  mode bits stripped) and rejected uploads leaving nothing on disk.
- V3: dashboard session 8 h expiry, setup/session tokens hashed at
  rest, a fresh setup token invalidating the previous unused one,
  dashboard password scrypt + re-salted on reset, user-login rate
  limit.
- V6/V8: scan webhook signing secret and internal target_dir never
  returned by scan list/status; uploaded sources deleted after the
  scan task finishes (success and failure).
"""
import hashlib
import io
import os
import sys
import tempfile
import uuid
import zipfile
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import HTTPException

_tmp = tempfile.mkdtemp(prefix="braimsec-test-asvs-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-asvs-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import auth as authmod  # noqa: E402
import dashboard_auth as dashauth  # noqa: E402
import main  # noqa: E402
import tasks  # noqa: E402
from billing import (create_org, ensure_owner_org, provision_key,  # noqa: E402
                     seed_plans, verify_key)
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()
authmod.init_auth_tables()
client = TestClient(main.app)


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


def _uid():
    return uuid.uuid4().hex[:10]


def _delete_org(org_id):
    db = get_db()
    try:
        for sql in (
                "DELETE FROM findings WHERE scan_id IN"
                " (SELECT id FROM scans WHERE org_id=?)",
                "DELETE FROM scans WHERE org_id=?",
                "DELETE FROM user_sessions WHERE org_id=?",
                "DELETE FROM password_resets WHERE org_id=?",
                "DELETE FROM users WHERE org_id=?",
                "DELETE FROM api_keys WHERE org_id=?",
                "DELETE FROM projects WHERE org_id=?",
                "DELETE FROM audit_log WHERE org_id=?",
                "DELETE FROM subscriptions WHERE org_id=?",
                "DELETE FROM usage_ledger WHERE org_id=?",
                "DELETE FROM organizations WHERE id=?"):
            db.execute(sql, (org_id,))
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def org():
    org_id = create_org(f"asvs-{_uid()}", plan="pro")
    yield org_id
    _delete_org(org_id)


def _h(key):
    return {"x-api-key": key}


def _insert_scan(org_id, webhook_secret=None, target_dir="/srv/internal/src"):
    scan_id = "scan" + _uid()
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, target_name, status,"
            " created_at, webhook_url, webhook_secret, target_dir)"
            " VALUES (?,?,?,?,?,?,?,?)",
            (scan_id, org_id, "proj.zip", "done",
             datetime.now(timezone.utc).isoformat(),
             "https://example.com/hook" if webhook_secret else None,
             webhook_secret, target_dir))
        db.commit()
    finally:
        db.close()
    return scan_id


# --------------------------------------------------------------------- V4
def test_cross_org_scan_status_results_and_list_invisible(org):
    other = create_org(f"asvs-other-{_uid()}", plan="pro")
    try:
        scan_id = _insert_scan(org)
        foreign = _h(provision_key(other, "v", role="viewer"))
        assert client.get(f"/api/scans/{scan_id}",
                          headers=foreign).status_code == 404
        assert client.get(f"/api/scans/{scan_id}/results",
                          headers=foreign).status_code == 404
        listed = client.get("/api/scans", headers=foreign).json()
        assert scan_id not in {s["id"] for s in listed}
    finally:
        _delete_org(other)


def test_suspended_org_kills_api_key_and_user_session(org):
    key = provision_key(org, "m", role="member")
    user = authmod.create_user(org, f"asvs-{_uid()}@example.com",
                               "correct-horse-12", role="member")
    session = authmod.create_session(user["id"], org)
    assert client.get("/api/scans", headers=_h(key)).status_code == 200
    assert client.get("/api/scans", headers=_h(session)).status_code == 200
    db = get_db()
    try:
        db.execute("UPDATE organizations SET status='suspended'"
                   " WHERE id=?", (org,))
        db.commit()
    finally:
        db.close()
    assert verify_key(key) is None
    assert authmod.verify_session(session) is None
    assert client.get("/api/scans", headers=_h(key)).status_code == 401
    assert client.get("/api/scans", headers=_h(session)).status_code == 401


# ------------------------------------------------------------------ V2/V6
def test_api_key_raw_nowhere_at_rest_audit_or_list(org):
    admin = provision_key(org, "admin", role="admin")
    raw = provision_key(org, "ci", role="member")
    db = get_db()
    try:
        row = db.execute(
            "SELECT * FROM api_keys WHERE org_id=? AND key_prefix=?",
            (org, raw[:8])).fetchone()
        assert row is not None
        assert raw not in " ".join(str(v) for v in dict(row).values())
        assert row["key_hash"] == hashlib.sha256(raw.encode()).hexdigest()
        details = [r["detail"] for r in db.execute(
            "SELECT detail FROM audit_log WHERE org_id=?", (org,))]
        assert details and all(raw not in d for d in details)
    finally:
        db.close()
    r = client.get("/api/keys", headers=_h(admin))
    assert r.status_code == 200, r.text
    assert raw not in r.text and "key_hash" not in r.text


def test_api_key_prefix_truncated_padded_caseflip_rejected(org):
    raw = provision_key(org, "ci", role="viewer")
    assert verify_key(raw) is not None
    for bad in (raw[:8], raw[:-1], raw + "x", " " + raw, raw + " ",
                raw.upper(), raw[3:], "bs_", ""):
        assert verify_key(bad) is None, bad[:12]
    assert client.get("/api/scans",
                      headers=_h(raw[:8])).status_code == 401


def test_credential_type_confusion_rejected(org):
    _wipe_dashboard()
    try:
        token = dashauth.create_setup_token()
        dashauth.setup_password(token, "dashboard-pass-1")
        dash_session = dashauth.login("dashboard-pass-1")
        assert dash_session
        # Dashboard session is not an API key.
        assert client.get("/api/scans",
                          headers=_h(dash_session)).status_code == 401
        # An API key is not a dashboard session.
        key = provision_key(org, "v", role="viewer")
        r = client.get("/api/security/overview",
                       headers={"x-dashboard-session": key})
        assert r.status_code == 401
    finally:
        _wipe_dashboard()


# -------------------------------------------------------------------- V12
def _zip(members, compression=zipfile.ZIP_DEFLATED):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression) as z:
        for name, data in members:
            if isinstance(name, zipfile.ZipInfo):
                z.writestr(name, data)
            else:
                z.writestr(name, data)
    buf.seek(0)
    return zipfile.ZipFile(buf)


def _extract(z, tmp_path):
    dest = tmp_path / "src"
    dest.mkdir(exist_ok=True)
    main._safe_extract(z, str(dest))
    return dest


@pytest.mark.parametrize("name", ["../evil.py", "a/../../evil.py",
                                  "/abs/evil.py", "..\\evil.py"])
def test_zip_member_traversal_rejected(tmp_path, name):
    # Backslash form is a plain filename on POSIX (contained); the
    # others must be refused and nothing may land outside dest.
    if "\\" in name:
        dest = _extract(_zip([(name, "x=1\n")]), tmp_path)
        assert list(dest.iterdir())
        assert not (tmp_path / "evil.py").exists()
        return
    with pytest.raises(HTTPException) as ei:
        _extract(_zip([("ok.py", "x=1\n"), (name, "x=2\n")]), tmp_path)
    assert ei.value.status_code == 400
    assert not (tmp_path / "evil.py").exists()
    assert not (tmp_path / "src" / "ok.py").exists()  # validate-first


def test_zip_symlink_member_rejected(tmp_path):
    zi = zipfile.ZipInfo("link.py")
    zi.create_system = 3
    zi.external_attr = 0o120777 << 16
    with pytest.raises(HTTPException) as ei:
        _extract(_zip([(zi, "/etc/passwd")]), tmp_path)
    assert ei.value.status_code == 400
    assert not (tmp_path / "src" / "link.py").exists()


def test_zip_compression_ratio_bomb_rejected(tmp_path):
    with pytest.raises(HTTPException) as ei:
        _extract(_zip([("big.py", b"\0" * 2_000_000)]), tmp_path)
    assert ei.value.status_code == 400
    assert "ratio" in ei.value.detail.lower()


def test_zip_member_total_and_count_caps(tmp_path, monkeypatch):
    monkeypatch.setattr(main, "MAX_ZIP_MEMBER_BYTES", 10)
    with pytest.raises(HTTPException):
        _extract(_zip([("a.py", b"x" * 11)],
                      compression=zipfile.ZIP_STORED), tmp_path)
    monkeypatch.setattr(main, "MAX_ZIP_MEMBER_BYTES", 1000)
    monkeypatch.setattr(main, "MAX_ZIP_UNCOMPRESSED_BYTES", 15)
    with pytest.raises(HTTPException):
        _extract(_zip([("a.py", b"x" * 10), ("b.py", b"y" * 10)],
                      compression=zipfile.ZIP_STORED), tmp_path)
    monkeypatch.setattr(main, "MAX_ZIP_UNCOMPRESSED_BYTES", 10 ** 9)
    monkeypatch.setattr(main, "MAX_ZIP_MEMBERS", 2)
    with pytest.raises(HTTPException):
        _extract(_zip([(f"f{i}.py", "x=1\n") for i in range(3)]),
                 tmp_path)


def test_zip_special_mode_bits_stripped(tmp_path):
    zi = zipfile.ZipInfo("suid.py")
    zi.create_system = 3
    zi.external_attr = 0o104777 << 16  # regular + setuid + rwxrwxrwx
    dest = _extract(_zip([(zi, "x=1\n")]), tmp_path)
    mode = os.lstat(dest / "suid.py").st_mode
    assert not mode & 0o7000  # no setuid/setgid/sticky
    assert not mode & 0o111   # not executable


def test_rejected_upload_leaves_nothing_on_disk(org, tmp_path, monkeypatch):
    member = provision_key(org, "m", role="member")
    workdir = tmp_path / "workdir"

    def _mkdtemp(prefix="", dir=None):
        workdir.mkdir(parents=True, exist_ok=True)
        return str(workdir)

    monkeypatch.setattr(main.tempfile, "mkdtemp", _mkdtemp)
    monkeypatch.setattr(main, "enqueue_scan",
                        lambda *a, **k: pytest.fail("must not enqueue"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("../evil.py", "x=1\n")
    r = client.post("/api/scans", headers=_h(member),
                    data={"permission_confirmed": "true"}, files={"file": ("p.zip", buf.getvalue(),
                                    "application/zip")})
    assert r.status_code == 400, r.text
    assert not workdir.exists() or not any(workdir.rglob("*"))
    # Non-zip payloads are likewise not retained.
    r = client.post("/api/scans", headers=_h(member),
                    data={"permission_confirmed": "true"}, files={"file": ("p.zip", b"not a zip",
                                    "application/zip")})
    assert r.status_code == 400, r.text
    assert not workdir.exists() or not any(workdir.rglob("*"))


# --------------------------------------------------------------------- V3
def _wipe_dashboard():
    db = get_db()
    try:
        db.execute("DELETE FROM dashboard_sessions")
        db.execute("DELETE FROM dashboard_setup_tokens")
        db.execute("DELETE FROM dashboard_auth")
        db.commit()
    finally:
        db.close()


@pytest.fixture()
def dashboard():
    _wipe_dashboard()
    yield
    _wipe_dashboard()


def test_dashboard_session_expiry_and_hashed_at_rest(dashboard):
    token = dashauth.create_setup_token()
    dashauth.setup_password(token, "dashboard-pass-1")
    now = datetime.now(timezone.utc)
    session = dashauth.login("dashboard-pass-1", now=now)
    assert session
    assert dashauth.verify_session(session, now=now + timedelta(hours=7))
    assert not dashauth.verify_session(
        session, now=now + timedelta(hours=8, seconds=1))
    db = get_db()
    try:
        rows = db.execute("SELECT token_hash FROM dashboard_sessions")
        hashes = [r["token_hash"] for r in rows]
        assert session not in hashes
        assert hashlib.sha256(session.encode()).hexdigest() in hashes
        pw = db.execute("SELECT password_hash FROM dashboard_auth"
                        " WHERE id=1").fetchone()["password_hash"]
        assert pw.startswith("scrypt$") and "dashboard-pass-1" not in pw
    finally:
        db.close()


def test_dashboard_new_setup_token_invalidates_previous(dashboard):
    first = dashauth.create_setup_token()
    second = dashauth.create_setup_token()
    with pytest.raises(dashauth.AuthError):
        dashauth.setup_password(first, "dashboard-pass-1")
    dashauth.setup_password(second, "dashboard-pass-1")
    db = get_db()
    try:
        stored = [r["token_hash"] for r in db.execute(
            "SELECT token_hash FROM dashboard_setup_tokens")]
        assert first not in stored and second not in stored
    finally:
        db.close()


def test_dashboard_password_resalted_on_reset(dashboard):
    dashauth.setup_password(dashauth.create_setup_token(),
                            "dashboard-pass-1")
    db = get_db()
    try:
        before = db.execute("SELECT password_hash FROM dashboard_auth"
                            " WHERE id=1").fetchone()["password_hash"]
    finally:
        db.close()
    dashauth.setup_password(dashauth.create_setup_token(),
                            "dashboard-pass-1", master_ok=True)
    db = get_db()
    try:
        after = db.execute("SELECT password_hash FROM dashboard_auth"
                           " WHERE id=1").fetchone()["password_hash"]
    finally:
        db.close()
    assert before != after


def test_user_login_rate_limited():
    codes = [client.post("/api/auth/login",
                         json={"email": "nobody-asvs@example.com",
                               "password": "wrong-password-1"}
                         ).status_code for _ in range(11)]
    assert codes[:10] == [401] * 10
    assert codes[10] == 429


# ------------------------------------------------------------------ V6/V8
def test_scan_list_and_status_never_return_webhook_secret(org):
    secret = "whsec-" + _uid() + _uid()
    scan_id = _insert_scan(org, webhook_secret=secret)
    viewer = _h(provision_key(org, "v", role="viewer"))
    r = client.get("/api/scans", headers=viewer)
    assert r.status_code == 200, r.text
    assert secret not in r.text and "webhook_secret" not in r.text
    assert "/srv/internal/src" not in r.text
    r = client.get(f"/api/scans/{scan_id}", headers=viewer)
    assert r.status_code == 200, r.text
    assert secret not in r.text and "webhook_secret" not in r.text
    assert "/srv/internal/src" not in r.text


class _FakeTask:
    class request:
        retries = 0
    max_retries = 0

    @staticmethod
    def retry(exc=None, countdown=None):
        raise exc


@pytest.mark.parametrize("engine_fails", [False, True])
def test_uploaded_sources_deleted_after_scan(org, tmp_path, monkeypatch,
                                             engine_fails):
    cleanup = tmp_path / "workdir"
    src = cleanup / "src"
    src.mkdir(parents=True)
    (src / "app.py").write_text("x = 1\n")
    scan_id = _insert_scan(org, target_dir=str(src))

    def _engine(d, scope=None):
        if engine_fails:
            raise ValueError("deterministic boom")
        return []

    monkeypatch.setattr(tasks, "sandbox_mode", lambda: "host")
    monkeypatch.setattr(tasks, "run_semgrep", _engine)
    monkeypatch.setattr(tasks, "run_gitleaks", lambda d: [])
    monkeypatch.setattr(tasks, "run_sca", lambda d: [])
    monkeypatch.setattr(tasks, "_deliver_webhook", lambda sid: None)
    monkeypatch.setattr(tasks, "_deliver_failure_email", lambda sid: None)
    monkeypatch.setattr(tasks, "_alert_owner_scan_failed",
                        lambda sid: None)
    tasks._run_scan_impl(_FakeTask(), scan_id, str(src),
                         cleanup_dir=str(cleanup))
    assert not cleanup.exists()
