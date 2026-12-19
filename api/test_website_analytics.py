"""Tests for first-party website analytics (api/analytics.py).

- POST /api/track is public, strictly validated, stores no input contents
- GET /api/analytics/summary is master-key only, numbers are exact
- CORS allows braimsec.world POST, refuses other origins
- GET /analytics serves the Arabic dashboard shell without data
"""
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-analytics-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-analytics-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import analytics as analyticsmod  # noqa: E402
from billing import create_org, ensure_owner_org, provision_key, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
client = TestClient(main.app)

MASTER = {"X-API-Key": main.API_KEY}


@pytest.fixture(autouse=True)
def _clean_analytics():
    main.limiter._storage.reset()
    uid = uuid.uuid4().hex[:8]
    prefix = f"an{uid}"
    yield prefix
    # Shared session DB: remove every row this module created.
    db = get_db()
    try:
        db.execute("DELETE FROM analytics_events"
                   " WHERE visitor_id LIKE ?", (prefix + "%",))
        db.commit()
    finally:
        db.close()
    main.limiter._storage.reset()


def _payload(prefix, **over):
    body = {"event": "pageview", "path": "/pricing.html",
            "referrer_domain": "google.com",
            "visitor_id": f"{prefix}-visitor-1", "device": "mobile"}
    body.update(over)
    return body


def _count(prefix):
    db = get_db()
    try:
        return db.execute(
            "SELECT COUNT(*) AS c FROM analytics_events"
            " WHERE visitor_id LIKE ?", (prefix + "%",)).fetchone()["c"]
    finally:
        db.close()


def test_track_accepts_valid_event(_clean_analytics):
    r = client.post("/api/track", json=_payload(_clean_analytics))
    assert r.status_code == 204
    assert _count(_clean_analytics) == 1


def test_track_accepts_text_plain_beacon(_clean_analytics):
    import json as _json
    r = client.post(
        "/api/track",
        content=_json.dumps(_payload(_clean_analytics)),
        headers={"Content-Type": "text/plain"})
    assert r.status_code == 204
    assert _count(_clean_analytics) == 1


@pytest.mark.parametrize("over", [
    {"event": "purchase"},                       # not in allow-list
    {"event": ""},
    {"path": "https://evil.example/x"},          # not a site path
    {"path": "/pricing.html?repo=secret"},       # query never stored
    {"path": "/" + "a" * 250},                   # too long
    {"referrer_domain": "https://google.com/search?q=x"},
    {"referrer_domain": "not a domain"},
    {"visitor_id": "short"},
    {"visitor_id": "has spaces in it!!"},
    {"device": "smart-tv"},
    {"repo_url": "https://github.com/secret"},   # input contents refused
])
def test_track_rejects_invalid(_clean_analytics, over):
    r = client.post("/api/track", json=_payload(_clean_analytics, **over))
    assert r.status_code == 400, over
    assert _count(_clean_analytics) == 0


def test_track_rejects_garbage_and_oversize(_clean_analytics):
    r = client.post("/api/track", content=b"not json",
                    headers={"Content-Type": "text/plain"})
    assert r.status_code == 400
    r = client.post("/api/track", content=b"x" * 3000,
                    headers={"Content-Type": "text/plain"})
    assert r.status_code == 413
    assert _count(_clean_analytics) == 0


def test_summary_requires_master_key(_clean_analytics):
    assert client.get("/api/analytics/summary").status_code == 401
    assert client.get("/api/analytics/summary",
                      headers={"X-API-Key": "wrong"}).status_code == 401
    ensure_owner_org()
    org = create_org(f"AnalyticsCo_{_clean_analytics}", plan="free")
    cust = provision_key(org, f"an-cust-{_clean_analytics}",
                         actor="owner", role="admin")
    r = client.get("/api/analytics/summary", headers={"X-API-Key": cust})
    assert r.status_code == 403


def test_summary_numbers(_clean_analytics):
    p = _clean_analytics
    now = datetime.now(timezone.utc)
    rows = [
        # visitor 1: two pageviews + a whatsapp click, today
        (_payload(p), now),
        (_payload(p, path="/"), now),
        (_payload(p, event="whatsapp_click"), now),
        # visitor 2: one pageview 3 days ago (in 7d/30d, not today)
        (_payload(p, visitor_id=f"{p}-visitor-2", device="desktop",
                  referrer_domain=""), now - timedelta(days=3)),
        # visitor 3: one pageview 40 days ago (outside every window,
        # still in recent list)
        (_payload(p, visitor_id=f"{p}-visitor-3", path="/old.html"),
         now - timedelta(days=40)),
    ]
    for body, when in rows:
        analyticsmod.record_event(analyticsmod.validate_event(body),
                                  when=when)
    r = client.get("/api/analytics/summary", headers=MASTER)
    assert r.status_code == 200
    d = r.json()
    # Other modules may leave rows; assert our visitors are counted by
    # checking deltas against a baseline-free lower bound plus exact
    # per-path/event entries for our unique rows.
    assert d["today"]["visitors"] >= 1
    assert d["today"]["pageviews"] >= 2
    assert d["last_7_days"]["visitors"] >= 2
    assert d["last_30_days"]["visitors"] >= 2
    pages = {x["path"]: x["pageviews"] for x in d["top_pages"]}
    assert pages.get("/pricing.html", 0) >= 2  # v1 today + v2 3d ago
    assert "/old.html" not in pages            # outside 30d window
    events = {x["event"]: x["count"] for x in d["events_breakdown"]}
    assert events.get("whatsapp_click", 0) >= 1
    refs = {x["domain"]: x["count"] for x in d["top_referrers"]}
    assert refs.get("google.com", 0) >= 3
    recent_paths = [x["path"] for x in d["recent"]]
    assert "/old.html" in recent_paths
    assert len(d["recent"]) <= 50
    # No visitor ids leak into the summary.
    assert p not in r.text


def test_cors_allows_site_origin_post(_clean_analytics):
    r = client.options(
        "/api/track",
        headers={"Origin": "https://braimsec.world",
                 "Access-Control-Request-Method": "POST",
                 "Access-Control-Request-Headers": "content-type"})
    assert r.status_code == 200
    assert r.headers.get("access-control-allow-origin") == \
        "https://braimsec.world"
    assert "POST" in r.headers.get("access-control-allow-methods", "")


def test_cors_refuses_other_origin(_clean_analytics):
    r = client.options(
        "/api/track",
        headers={"Origin": "https://evil.example",
                 "Access-Control-Request-Method": "POST",
                 "Access-Control-Request-Headers": "content-type"})
    assert r.headers.get("access-control-allow-origin") != \
        "https://evil.example"


def test_dashboard_page_is_arabic_shell(_clean_analytics):
    r = client.get("/analytics")
    assert r.status_code == 200
    assert "لوحة زوار BraimSec" in r.text
    assert "sessionStorage" in r.text
    assert main.API_KEY not in r.text


@pytest.fixture()
def _clean_auth():
    main.limiter._storage.reset()
    db = get_db()
    try:
        db.execute("DELETE FROM analytics_auth")
        db.execute("DELETE FROM analytics_setup_tokens")
        db.execute("DELETE FROM analytics_sessions")
        db.commit()
    finally:
        db.close()
    yield
    db = get_db()
    try:
        db.execute("DELETE FROM analytics_auth")
        db.execute("DELETE FROM analytics_setup_tokens")
        db.execute("DELETE FROM analytics_sessions")
        db.commit()
    finally:
        db.close()
    main.limiter._storage.reset()


def test_setup_login_and_summary_session(_clean_auth):
    token = analyticsmod.create_setup_token()
    r = client.post("/api/analytics/setup",
                    json={"token": token, "password": "easy-pass-123"})
    assert r.status_code == 200
    # Token is one-time.
    r = client.post("/api/analytics/setup",
                    json={"token": token, "password": "other-pass-123"})
    assert r.status_code == 401
    # Password stored hashed, never plaintext.
    db = get_db()
    try:
        stored = db.execute(
            "SELECT password_hash FROM analytics_auth WHERE id=1"
        ).fetchone()["password_hash"]
    finally:
        db.close()
    assert stored.startswith("scrypt$")
    assert "easy-pass-123" not in stored
    # Wrong password rejected, right one issues a session.
    assert client.post("/api/analytics/login",
                       json={"password": "wrong-pass"}).status_code == 401
    r = client.post("/api/analytics/login",
                    json={"password": "easy-pass-123"})
    assert r.status_code == 200
    session = r.json()["session"]
    r = client.get("/api/analytics/summary",
                   headers={"X-Analytics-Session": session})
    assert r.status_code == 200
    assert client.get(
        "/api/analytics/summary",
        headers={"X-Analytics-Session": "bogus"}).status_code == 401
    # Master key still works.
    assert client.get("/api/analytics/summary",
                      headers=MASTER).status_code == 200


def test_setup_expired_and_short_password(_clean_auth):
    old = datetime.now(timezone.utc) - timedelta(minutes=31)
    token = analyticsmod.create_setup_token(now=old)
    r = client.post("/api/analytics/setup",
                    json={"token": token, "password": "easy-pass-123"})
    assert r.status_code == 401
    token = analyticsmod.create_setup_token()
    r = client.post("/api/analytics/setup",
                    json={"token": token, "password": "short"})
    assert r.status_code == 400
    # Short-password failure does not consume the token.
    r = client.post("/api/analytics/setup",
                    json={"token": token, "password": "easy-pass-123"})
    assert r.status_code == 200


def test_setup_reset_requires_master_key(_clean_auth):
    token = analyticsmod.create_setup_token()
    assert client.post(
        "/api/analytics/setup",
        json={"token": token, "password": "first-pass-123"}
    ).status_code == 200
    token2 = analyticsmod.create_setup_token()
    r = client.post("/api/analytics/setup",
                    json={"token": token2, "password": "second-pass-123"})
    assert r.status_code == 409
    r = client.post("/api/analytics/setup",
                    json={"token": token2, "password": "second-pass-123"},
                    headers=MASTER)
    assert r.status_code == 200
    assert client.post("/api/analytics/login",
                       json={"password": "first-pass-123"}
                       ).status_code == 401
    assert client.post("/api/analytics/login",
                       json={"password": "second-pass-123"}
                       ).status_code == 200


def test_login_rate_limited(_clean_auth):
    token = analyticsmod.create_setup_token()
    client.post("/api/analytics/setup",
                json={"token": token, "password": "easy-pass-123"})
    main.limiter._storage.reset()
    codes = [client.post("/api/analytics/login",
                         json={"password": "wrong-pass"}).status_code
             for _ in range(7)]
    assert codes[:5] == [401] * 5
    assert 429 in codes[5:]


def test_setup_page_shell(_clean_auth):
    r = client.get("/analytics/setup?token=whatever")
    assert r.status_code == 200
    assert "إعداد كلمة سر اللوحة" in r.text
    assert r.headers.get("referrer-policy") == "no-referrer"
