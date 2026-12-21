"""Plan-limit gates, security headers, dependency/error/lead alerts,
and VCS OAuth friction fixes.

Covers the catalog enforcement in main.require_plan_feature (project
maximum, PDF, webhooks, audit log), the already-existing scan/AI/seat
quotas, security headers, dependency-alert channel fan-out with
dedupe, throttled critical-error alerts, the trial-lead owner alert
(enabled-only), and vcs_oauth pagination/rollback.

No real email/Telegram/network: senders are monkeypatched fixtures.
Shared session DB: unique orgs everywhere, rows cleaned up after.
"""
import logging
import os
import sys
import tempfile
import uuid
from pathlib import Path

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-plangates-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-plangates-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from billing import (create_org, ensure_owner_org, provision_key,
                     quota_check,  # noqa: E402
                     record_usage, seed_plans, start_trial)
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()
MASTER = main.API_KEY
_ORGS = []


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


@pytest.fixture(autouse=True)
def _cleanup():
    yield
    if not _ORGS:
        return
    db = get_db()
    try:
        marks = ",".join("?" * len(_ORGS))
        for table in ("dependency_alerts", "notifications", "alert_emails",
                      "team_invites", "projects", "schedules",
                      "report_schedules", "vcs_repos", "vcs_connections",
                      "usage_ledger", "audit_log", "api_keys",
                      "subscriptions"):
            try:
                db.execute(f"DELETE FROM {table} WHERE org_id IN ({marks})",
                           _ORGS)
            except Exception:  # noqa: BLE001 - table may not exist yet
                db.rollback()
        db.execute(f"DELETE FROM organizations WHERE id IN ({marks})", _ORGS)
        db.commit()
    finally:
        db.close()
    _ORGS.clear()


def _org(plan="free"):
    org = create_org(f"GateCo-{uuid.uuid4().hex[:8]}", plan=plan)
    _ORGS.append(org)
    admin = provision_key(org, "admin", actor="owner", role="admin")
    member = provision_key(org, "member", actor="owner", role="member")
    return org, admin, member


def _h(key):
    return {"x-api-key": key}


def _target():
    d = Path(main.SCAN_ROOT) / f"pytest-gates-{uuid.uuid4().hex[:8]}"
    d.mkdir(parents=True, exist_ok=True)
    (d / "a.py").write_text("x = 1\n")
    return str(d)


# ---------------------------------------------------------------------------
# 1. Plan gates
# ---------------------------------------------------------------------------

def test_project_maximum_free_vs_pro_vs_owner():
    c = TestClient(main.app)
    _, admin, _ = _org("free")          # free: max_projects=1
    r1 = c.post("/api/projects", headers=_h(admin), json={"name": "one"})
    assert r1.status_code == 200, r1.text
    r2 = c.post("/api/projects", headers=_h(admin), json={"name": "two"})
    assert r2.status_code == 402
    assert "Project limit reached (1/1" in r2.json()["detail"]

    _, pro_admin, _ = _org("pro")       # pro: max_projects=10
    for i in range(3):
        r = c.post("/api/projects", headers=_h(pro_admin),
                   json={"name": f"p{i}"})
        assert r.status_code == 200, r.text

    # Owner org is never gated (legacy team plan, operator's own org).
    name = f"owner-proj-{uuid.uuid4().hex[:6]}"
    r = c.post("/api/projects", headers=_h(MASTER), json={"name": name})
    assert r.status_code == 200, r.text
    pid = r.json()["project_id"]
    c.delete(f"/api/projects/{pid}", headers=_h(MASTER))


def test_pdf_gate_free_blocked_pro_and_trial_pass():
    c = TestClient(main.app)
    _, _, free_member = _org("free")
    r = c.get("/api/scans/nope/report.pdf", headers=_h(free_member))
    assert r.status_code == 402
    assert "PDF reports is not included" in r.json()["detail"]
    r = c.post("/api/reports/executive", headers=_h(free_member), json={})
    assert r.status_code == 402
    r = c.post("/api/report-schedules", headers=_h(free_member), json={
        "name": "weekly", "frequency": "weekly", "run_time": "09:00",
        "weekday": 1, "timezone": "Asia/Beirut"})
    assert r.status_code == 402

    _, _, pro_member = _org("pro")
    # Gate passes: the failure is now "scan not found", not plan.
    r = c.get("/api/scans/nope/report.pdf", headers=_h(pro_member))
    assert r.status_code == 404, r.text

    trial_org, _, trial_member = _org("free")
    start_trial(trial_org)              # 7-day Pro trial
    r = c.get("/api/scans/nope/report.pdf", headers=_h(trial_member))
    assert r.status_code == 404, r.text
    # ...but the trial is Pro, and Pro has no audit-log feature.
    r = c.get("/api/audit-log", headers=_h(trial_member))
    assert r.status_code == 402


def test_audit_log_gate_advanced_only_owner_bypass():
    c = TestClient(main.app)
    _, _, pro_member = _org("pro")
    assert c.get("/api/audit-log",
                 headers=_h(pro_member)).status_code == 402
    assert c.get("/api/audit-log/export.csv",
                 headers=_h(pro_member)).status_code == 402

    _, _, adv_member = _org("advanced")  # catalog: audit-log included
    r = c.get("/api/audit-log", headers=_h(adv_member))
    assert r.status_code == 200, r.text

    r = c.get("/api/audit-log", headers=_h(MASTER))  # owner bypass
    assert r.status_code == 200, r.text


def test_webhooks_gate_schedule_slack_signing():
    c = TestClient(main.app)
    _, _, free_member = _org("free")
    body = {"name": "nightly", "target_path": _target(),
            "frequency": "daily", "run_time": "02:00",
            "timezone": "Asia/Beirut", "alert_severity": "warning",
            "webhook_url": "https://93.184.216.34/hook",
            "permission_confirmed": True}
    r = c.post("/api/schedules", headers=_h(free_member), json=body)
    assert r.status_code == 402, r.text
    assert "Webhook alerts is not included" in r.json()["detail"]
    # Without a webhook (email alerts) the same schedule is fine.
    body["webhook_url"] = ""
    r = c.post("/api/schedules", headers=_h(free_member), json=body)
    assert r.status_code == 200, r.text

    r = c.post("/api/slack-webhooks", headers=_h(free_member),
               json={"webhook_url": "https://hooks.slack.com/x"})
    assert r.status_code == 402
    r = c.post("/api/webhook-signing/rotate", headers=_h(free_member))
    assert r.status_code == 402

    _, _, pro_member = _org("pro")
    body["webhook_url"] = "https://93.184.216.34/hook"
    r = c.post("/api/schedules", headers=_h(pro_member), json=body)
    assert r.status_code == 200, r.text
    r = c.post("/api/webhook-signing/rotate", headers=_h(pro_member))
    assert r.status_code == 200, r.text


def test_scan_ai_and_seat_quotas_still_enforced():
    free_org, _, _ = _org("free")
    # AI quota: free includes 0 ai_reviews.
    allowed, used, quota = quota_check(free_org, "ai_review", 1)
    assert (allowed, quota) == (False, 0)
    pro_org, _, _ = _org("pro")
    allowed, _, quota = quota_check(pro_org, "ai_review", 1)
    assert allowed and quota == 200
    # Scan quota: exhaust free's 10.
    for _ in range(10):
        record_usage(free_org, "scan")
    allowed, used, quota = quota_check(free_org, "scan", 1)
    assert (allowed, used, quota) == (False, 10, 10)
    # Seats: free max_seats=1 — first invite takes the seat, second 409s.
    import team as teammod
    teammod.create_invite(free_org, f"a-{uuid.uuid4().hex[:6]}@x.com",
                          "member", "owner", actor_role="owner")
    with pytest.raises(teammod.TeamConflictError):
        teammod.create_invite(free_org, f"b-{uuid.uuid4().hex[:6]}@x.com",
                              "member", "owner", actor_role="owner")


# ---------------------------------------------------------------------------
# 3. Security headers
# ---------------------------------------------------------------------------

def test_security_headers_present_and_hsts_https_only():
    c = TestClient(main.app)
    r = c.get("/api/plans")
    assert r.status_code == 200
    assert "frame-ancestors 'none'" in r.headers["content-security-policy"]
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "camera=()" in r.headers["permissions-policy"]
    assert "strict-transport-security" not in r.headers  # plain http

    r = c.get("/api/plans", headers={"x-forwarded-proto": "https"})
    assert r.headers["strict-transport-security"].startswith(
        "max-age=31536000")

    # Even a 401 carries the headers (outermost middleware).
    r = c.get("/api/scans")
    assert r.status_code == 401
    assert r.headers["x-frame-options"] == "DENY"
    assert r.headers["cache-control"] == "no-store"


def test_caddyfile_edge_headers():
    caddy = (Path(__file__).resolve().parent.parent
             / "deploy" / "Caddyfile").read_text()
    assert "X-Frame-Options DENY" in caddy
    assert "Permissions-Policy" in caddy


# ---------------------------------------------------------------------------
# 4. Dependency alerts fan-out
# ---------------------------------------------------------------------------

def _dep_alert(org, name="requests", vuln="GHSA-test-1", ack=False):
    import dependency_monitor as dm
    db = get_db()
    try:
        dm.ensure_tables(db)
        cur = db.execute(
            "INSERT INTO dependency_alerts (org_id, target_name, ecosystem,"
            " name, version, vuln_id, severity, summary, fixed_version,"
            " first_seen_at, last_seen_at, acknowledged_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
            (org, "myapp", "PyPI", name, "2.0.0", vuln, "high", "s",
             "2.0.1", "2026-12-21T00:00:00+00:00",
             "2026-12-21T00:00:00+00:00",
             "2026-12-21T01:00:00+00:00" if ack else None))
        db.commit()
        return cur.lastrowid
    finally:
        db.close()


def _alert_email(org, email, enabled=1):
    db = get_db()
    try:
        db.execute("INSERT INTO alert_emails (org_id, email, enabled,"
                   " created_at) VALUES (?,?,?,?)",
                   (org, email, enabled, "2026-12-21T00:00:00+00:00"))
        db.commit()
    finally:
        db.close()


def test_dependency_alerts_grouped_deduped_and_optout(monkeypatch):
    import dependency_monitor as dm
    import email_alerts
    sent = []
    monkeypatch.setattr(
        email_alerts, "send_email",
        lambda to, subj, text, html=None: sent.append((to, subj))
        or (True, 1, None))

    org, _, _ = _org("pro")
    _alert_email(org, "ops@example.com", enabled=1)
    _alert_email(org, "muted@example.com", enabled=0)  # opt-out
    a1 = _dep_alert(org, "requests", "GHSA-aaa")
    a2 = _dep_alert(org, "flask", "GHSA-bbb")
    _dep_alert(org, "django", "GHSA-ccc", ack=True)  # acknowledged: skip

    out = dm.dispatch_alert_notifications()
    mine = [s for s in sent if s[0] == "ops@example.com"]
    assert len(mine) == 1                      # one grouped message
    assert "2" in mine[0][1]
    assert not [s for s in sent if s[0] == "muted@example.com"]
    db = get_db()
    try:
        rows = {r["id"]: r["notified_at"] for r in db.execute(
            "SELECT id, notified_at FROM dependency_alerts"
            " WHERE org_id=?", (org,))}
        notifs = db.execute(
            "SELECT channel, status, event FROM notifications"
            " WHERE org_id=?", (org,)).fetchall()
    finally:
        db.close()
    assert rows[a1] and rows[a2]               # stamped
    assert [(n["channel"], n["status"], n["event"]) for n in notifs] == [
        ("email", "sent", "dependency.vuln")]

    sent.clear()
    dm.dispatch_alert_notifications()          # re-sweep: no re-spam
    assert not [s for s in sent if s[0] == "ops@example.com"]


def test_dependency_alerts_pending_until_channel_added(monkeypatch):
    import dependency_monitor as dm
    import email_alerts
    sent = []
    monkeypatch.setattr(
        email_alerts, "send_email",
        lambda to, subj, text, html=None: sent.append(to) or (True, 1, None))
    org, _, _ = _org("pro")
    aid = _dep_alert(org, "numpy", "GHSA-ddd")
    dm.dispatch_alert_notifications()          # no channel configured
    db = get_db()
    try:
        stamped = db.execute(
            "SELECT notified_at FROM dependency_alerts WHERE id=?",
            (aid,)).fetchone()["notified_at"]
    finally:
        db.close()
    assert stamped is None                     # stays pending
    _alert_email(org, "later@example.com", enabled=1)
    dm.dispatch_alert_notifications()          # channel added: digest
    assert "later@example.com" in sent


# ---------------------------------------------------------------------------
# 5. Critical-error alerts + 14. lead alert
# ---------------------------------------------------------------------------

def _record(name, msg):
    return logging.LogRecord(name, logging.ERROR, __file__, 1, msg,
                             (), None)


def test_error_alert_throttled_per_fingerprint(monkeypatch):
    import error_alerts
    monkeypatch.setenv("BRAIMSEC_ERROR_ALERT_COOLDOWN_S", "3600")
    error_alerts._recent.clear()
    sent = []
    handler = error_alerts.CriticalErrorAlertHandler()
    handler.sender = lambda subj, text: sent.append(subj) or True
    uniq = uuid.uuid4().hex[:8]
    handler.emit(_record("braimsec.test", f"boom {uniq}"))
    handler.emit(_record("braimsec.test", f"boom {uniq}"))   # throttled
    handler.emit(_record("braimsec.test", f"other {uniq}"))  # new: sends
    handler.emit(_record("braimsec.email_alerts", f"skip {uniq}"))
    assert len(sent) == 2
    # Clean throttle rows this test stamped.
    db = get_db()
    try:
        for msg in (f"boom {uniq}", f"other {uniq}"):
            db.execute("DELETE FROM owner_alert_throttle WHERE event=?",
                       (error_alerts.fingerprint(
                           _record("braimsec.test", msg)),))
        db.commit()
    finally:
        db.close()
    error_alerts._recent.clear()


def test_owner_channels_respect_enabled_and_lead_alert(monkeypatch):
    import email_alerts
    import error_alerts
    import telegram_alerts
    emails, telegrams = [], []
    monkeypatch.setattr(email_alerts, "smtp_configured", lambda: True)
    monkeypatch.setattr(email_alerts, "get_org_emails", lambda org: [
        {"email": "on@example.com", "enabled": 1},
        {"email": "off@example.com", "enabled": 0}])
    monkeypatch.setattr(
        email_alerts, "send_email",
        lambda to, subj, text, html=None: emails.append((to, subj, html))
        or (True, 1, None))
    monkeypatch.setattr(telegram_alerts, "telegram_configured",
                        lambda: True)
    monkeypatch.setattr(telegram_alerts, "get_org_chats",
                        lambda org: [{"chat_id": "4242"}])
    monkeypatch.setattr(
        telegram_alerts, "send_telegram",
        lambda chat, text: telegrams.append((chat, text)) or (True, 1, None))

    assert error_alerts.send_owner_channels("Subj", "a<b>") is True
    assert [e[0] for e in emails] == ["on@example.com"]  # opt-out honored
    assert "a&lt;b&gt;" in emails[0][2]                  # HTML escaped
    assert telegrams and telegrams[0][0] == "4242"

    emails.clear(); telegrams.clear()
    main._alert_owner_new_lead("lead@example.com", None,
                               "https://github.com/x/y")
    assert [e[0] for e in emails] == ["on@example.com"]
    assert emails[0][1] == "New BraimSec trial lead"
    assert telegrams[0][1].startswith("🎯 New trial lead:")


# ---------------------------------------------------------------------------
# 15. VCS OAuth friction fixes
# ---------------------------------------------------------------------------

def test_vcs_repo_listing_paginates(monkeypatch):
    import vcs_oauth
    pages = {1: [{"id": i, "full_name": f"o/r{i}",
                  "html_url": f"https://github.com/o/r{i}",
                  "default_branch": "main", "private": False}
                 for i in range(100)],
             2: [{"id": 100, "full_name": "o/last",
                  "html_url": "https://github.com/o/last",
                  "default_branch": "main", "private": True}]}
    monkeypatch.setattr(vcs_oauth, "connection_token",
                        lambda org, prov: "tok")
    monkeypatch.setattr(
        vcs_oauth, "_http_json",
        lambda method, url, prov, token=None, payload=None:
        pages[int(url.rsplit("page=", 1)[1])])
    org, _, _ = _org("pro")
    repos = vcs_oauth.list_remote_repos(org, "github")
    assert len(repos) == 101
    assert repos[-1]["full_name"] == "o/last"


def test_vcs_relink_rolls_back_secret_on_webhook_failure(monkeypatch):
    import vcs_oauth
    org, _, _ = _org("pro")
    db = get_db()
    try:
        db.execute(
            "INSERT INTO vcs_repos (id, org_id, provider, repo_url,"
            " full_name, branch, webhook_secret_hash, webhook_secret_enc,"
            " webhook_url, alert_severity, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            ("repo-rollback-1", org, "github",
             "https://github.com/o/r", "o/r", "main", "OLDHASH",
             "OLDENC", "", "warning", "2026-12-21T00:00:00+00:00"))
        db.commit()
    finally:
        db.close()
    monkeypatch.setattr(vcs_oauth, "connection_token",
                        lambda o, p: "tok")
    monkeypatch.setattr(vcs_oauth, "get_connection",
                        lambda o, p: {"id": "conn1"})
    monkeypatch.setattr(vcs_oauth, "list_remote_repos", lambda o, p: [{
        "provider_repo_id": "7", "full_name": "o/r",
        "repo_url": "https://github.com/o/r",
        "default_branch": "main", "private": False,
        "already_connected": True}])

    def _fail(*a, **k):
        raise vcs_oauth.OAuthError("github webhook install failed",
                                   status=502)
    monkeypatch.setattr(vcs_oauth, "install_webhook", _fail)
    results = vcs_oauth.select_repos(org, "github", ["7"],
                                     "https://api.example.com/hook")
    assert results[0]["status"] == "error"
    db = get_db()
    try:
        row = db.execute("SELECT webhook_secret_hash, webhook_secret_enc"
                         " FROM vcs_repos WHERE id='repo-rollback-1'"
                         ).fetchone()
    finally:
        db.close()
    # The manual webhook's secret must survive the failed re-link.
    assert (row["webhook_secret_hash"], row["webhook_secret_enc"]) == \
        ("OLDHASH", "OLDENC")
