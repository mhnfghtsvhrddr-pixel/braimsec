"""Lifecycle emails: templates, skipped recording, trial-ending dedupe."""
import os
import sys
import tempfile

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-lifecycle-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-lifecycle-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import lifecycle_emails as le  # noqa: E402
from billing import create_org, seed_plans, start_trial  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
import auth as _auth  # noqa: E402
_auth.init_auth_tables()


@pytest.fixture(autouse=True)
def _no_smtp(monkeypatch):
    for k in list(os.environ):
        if k.startswith("BRAIMSEC_SMTP_"):
            monkeypatch.delenv(k, raising=False)


def test_templates_all_kinds():
    for kind in le.KINDS:
        subject, text, html = le.build_lifecycle_email(kind, "2026-12-26")
        assert "BraimSec" in subject or "BraimSec" in text
        assert "support@braimsec.world" in text
        assert "#0a1120" in html  # unified navy identity
    with pytest.raises(ValueError):
        le.build_lifecycle_email("nope")


def test_welcome_and_cancel_copy_is_honest():
    _, text, _ = le.build_lifecycle_email("welcome")
    assert "7-day" in text and "nothing will be charged" in text
    _, text, _ = le.build_lifecycle_email("cancelled")
    assert "cancelled" in text and "data is kept" in text


def test_send_without_smtp_records_skipped():
    org = create_org("lifecycle-skip@example.com")
    out = le.send_lifecycle_email(org, "lifecycle-skip@example.com",
                                  "welcome")
    assert out["status"] == "skipped"
    db = get_db()
    try:
        row = db.execute(
            "SELECT status, channel FROM notifications WHERE org_id=?"
            " AND event='lifecycle.welcome'", (org,)).fetchone()
    finally:
        db.close()
    assert row["status"] == "skipped" and row["channel"] == "email"


def test_trial_ending_dedupes():
    org = create_org("lifecycle-trial@example.com")
    start_trial(org, "pro", days=1)  # ends within 2 days
    db = get_db()
    try:
        db.execute(
            "INSERT INTO users (id, org_id, email, password_hash, role,"
            " created_at) VALUES (?,?,?,?,?,datetime('now'))",
            ("u-lifecycle-1", org, "lifecycle-trial@example.com", "x",
             "owner"))
        db.commit()
    finally:
        db.close()
    first = le.notify_trials_ending(within_days=2)
    assert first["candidates"] >= 1
    second = le.notify_trials_ending(within_days=2)
    assert second["sent"] == 0  # deduped / skipped, never re-sent
    db = get_db()
    try:
        n = db.execute(
            "SELECT COUNT(*) AS c FROM notifications WHERE org_id=?"
            " AND event='lifecycle.trial_ending'", (org,)).fetchone()["c"]
    finally:
        db.close()
    assert n == 1


@pytest.fixture(autouse=True)
def _cleanup_shared_rows():
    """test_schedules reads notifications bare; never leave lifecycle rows."""
    yield
    db = get_db()
    try:
        db.execute("DELETE FROM notifications WHERE event LIKE 'lifecycle.%'")
        db.execute("DELETE FROM users WHERE email LIKE 'lifecycle-%'")
        db.execute("DELETE FROM subscriptions WHERE org_id IN"
                   " (SELECT id FROM organizations"
                   "  WHERE name LIKE 'lifecycle-%')")
        db.execute("DELETE FROM organizations WHERE name LIKE 'lifecycle-%'")
        db.commit()
    finally:
        db.close()
