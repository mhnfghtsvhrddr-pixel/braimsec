"""Trial UX spec: error/fallback, draft, exit, cancel/delete, funnel.

- /trial page carries steps, draft, retry, back/save-exit, aria
  progressbar, encrypted-connection note, WhatsApp welcome, honest
  cancel/delete text (AR+EN).
- Funnel events are accepted by /api/track, input contents rejected.
- Registering starts the marketed 7-day Pro trial.
- Instant cancel + permanent account delete work; owner org refused.
"""
import os
import sys
import tempfile
import uuid
from datetime import datetime, timezone

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-trialux-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-trialux-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from billing import create_org, ensure_owner_org, provision_key, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()
client = TestClient(main.app)


@pytest.fixture(autouse=True)
def _reset_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


def _register():
    email = f"ux{uuid.uuid4().hex[:10]}@example.com"
    r = client.post("/api/auth/register",
                    json={"email": email, "password": "long-enough-pass-1"})
    assert r.status_code == 200, r.text
    return email, {"X-API-Key": r.json()["session_token"]}


def test_trial_page_has_fallback_draft_exit_and_aria():
    r = client.get("/trial")
    assert r.status_code == 200
    for needle in ("braimsec_trial_draft", "errbox", "retry-b",
                   "back-b", "save-exit-b", "draft-resume",
                   'role="progressbar"', "aria-valuenow",
                   'aria-live="polite"', "trial_step_start",
                   "trial_step_complete", "trial_step_fail",
                   "trial_cancel", "trial_retry",
                   "أهلاً فيك بمنصة BraimSec",
                   "اتصال مشفر وآمن", "Encrypted & secure",
                   "إلغاء الاشتراك فوراً", "DELETE",
                   "wa.me/96176084582",
                   # 422 detail arrays are flattened, never
                   # "[object Object]" in the status line
                   "function detailText(d)", "detailText(j.detail)",
                   "detailText(jj.detail)",
                   "@media(max-width:640px)",
                   "form>button{flex:1 1 100%;width:100%;min-height:56px"):
        assert needle in r.text, needle


def test_funnel_events_accepted_input_rejected():
    vid = "ux" + uuid.uuid4().hex[:12]
    for ev in ("trial_step_start", "trial_step_complete",
               "trial_step_fail", "trial_cancel", "trial_retry"):
        r = client.post("/api/track", json={
            "event": ev, "path": "/trial", "referrer_domain": "",
            "visitor_id": vid, "device": "mobile"})
        assert r.status_code in (200, 204), (ev, r.text)
    r = client.post("/api/track", json={
        "event": "trial_step_start", "path": "/trial",
        "referrer_domain": "", "visitor_id": vid, "device": "mobile",
        "repo_url": "https://github.com/secret/repo"})
    assert r.status_code == 400
    db = get_db()
    try:
        db.execute("DELETE FROM analytics_events WHERE visitor_id=?", (vid,))
        db.commit()
    finally:
        db.close()


def test_register_starts_seven_day_pro_trial():
    _email, hdr = _register()
    r = client.get("/api/subscription", headers=hdr)
    assert r.status_code == 200, r.text
    sub = r.json()
    assert sub["status"] == "trialing"
    assert sub["plan_id"] == "pro"
    end = datetime.fromisoformat(sub["trial_ends_at"])
    days = (end - datetime.now(timezone.utc)).total_seconds() / 86400
    assert 6.9 < days <= 7.0


def test_instant_cancel_keeps_access_and_data():
    _email, hdr = _register()
    r = client.post("/api/subscription/cancel", headers=hdr)
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "canceled"
    assert r.json()["access_until"]
    # Idempotent + data kept (subscription still readable).
    assert client.post("/api/subscription/cancel",
                       headers=hdr).status_code == 200
    assert client.get("/api/subscription", headers=hdr).status_code == 200


def test_delete_account_requires_confirm_and_removes_everything():
    email, hdr = _register()
    r = client.request("DELETE", "/api/account", headers=hdr, json={})
    assert r.status_code == 400
    r = client.request("DELETE", "/api/account", headers=hdr,
                       json={"confirm": "DELETE"})
    assert r.status_code == 200, r.text
    assert r.json()["deleted"]["organizations"] == 1
    # Session is dead and the email can register again (user row gone).
    assert client.get("/api/subscription", headers=hdr).status_code == 401
    r = client.post("/api/auth/register",
                    json={"email": email, "password": "long-enough-pass-1"})
    assert r.status_code == 200
    hdr2 = {"X-API-Key": r.json()["session_token"]}
    client.request("DELETE", "/api/account", headers=hdr2,
                   json={"confirm": "DELETE"})


def test_owner_org_cannot_cancel_or_delete():
    hdr = {"X-API-Key": main.API_KEY}
    assert client.post("/api/subscription/cancel",
                       headers=hdr).status_code == 403
    r = client.request("DELETE", "/api/account", headers=hdr,
                       json={"confirm": "DELETE"})
    assert r.status_code == 403


def test_member_key_cannot_cancel():
    org = create_org(f"member{uuid.uuid4().hex[:8]}@example.com")
    key = provision_key(org, name="m", role="member")
    r = client.post("/api/subscription/cancel",
                    headers={"X-API-Key": key})
    assert r.status_code == 403
    from billing import delete_org_data
    delete_org_data(org)
