"""Monthly KPI tests (api/kpi.py): honest rates, paid!=trial, retention."""
import os
import sys
import tempfile
import uuid

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-kpi-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-kpi-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import kpi as kpimod  # noqa: E402
from database import get_db, init_db  # noqa: E402
from invoices import init_invoice_tables  # noqa: E402

init_db()
init_invoice_tables()
client = TestClient(main.app)
MASTER = {"X-API-Key": main.API_KEY}
MONTH = "2020-03"  # far past: no other module writes here


@pytest.fixture()
def seeded():
    uid = uuid.uuid4().hex[:8]
    org_a, org_b = f"kpi{uid}a", f"kpi{uid}b"
    db = get_db()
    try:
        # 4 visitors in March 2020 (Beirut), 2 orgs created then.
        for i in range(4):
            db.execute(
                "INSERT INTO analytics_events (created_at,event,path,"
                "referrer_domain,visitor_id,device) VALUES"
                " ('2020-03-10T10:00:00+00:00','pageview','/','',?,"
                "'mobile')", (f"kpi{uid}v{i}",))
        for org in (org_a, org_b):
            db.execute(
                "INSERT INTO organizations (id,name,plan,status,"
                "created_at) VALUES (?,?,'free','active',"
                "'2020-03-05T10:00:00+00:00')", (org, org))
        # org_a paid Feb+Mar (retained), org_b only trialing.
        for n, (ps, pe) in enumerate((
                ("2020-02-01T00:00:00+00:00", "2020-03-01T00:00:00+00:00"),
                ("2020-03-01T00:00:00+00:00", "2020-04-01T00:00:00+00:00"))):
            db.execute(
                "INSERT INTO invoices (id,number,org_id,tier,cycle,"
                "plan_id,amount_cents,payment_method,status,"
                "period_start,period_end,issued_at) VALUES"
                " (?,?,?,'starter','monthly','starter',1000,'whish',"
                "'paid',?,?,?)",
                (f"inv{uid}{n}", f"KPI-{uid}-{n}", org_a, ps, pe, ps))
        db.execute(
            "INSERT INTO subscriptions (id,org_id,plan_id,status,"
            "current_period_start,current_period_end,trial_ends_at,"
            "created_at) VALUES (?,?, 'pro','trialing',"
            "'2020-03-05T00:00:00+00:00','2020-03-12T00:00:00+00:00',"
            "'2020-03-12T00:00:00+00:00','2020-03-05T00:00:00+00:00')",
            (f"sub{uid}", org_b))
        # Two finished scans: 60s and 180s -> median/avg 120s.
        for n, (st, fin) in enumerate((
                ("2020-03-10T10:00:00+00:00", "2020-03-10T10:01:00+00:00"),
                ("2020-03-10T11:00:00+00:00", "2020-03-10T11:03:00+00:00"))):
            db.execute(
                "INSERT INTO scans (id,target_name,status,created_at,"
                "started_at,finished_at,org_id) VALUES"
                " (?,?,'done',?,?,?,?)",
                (f"scan{uid}{n}", "t", st, st, fin, org_a))
        # One of the finished scans was a public trial scan, and the
        # system trial org exists — it must not count as a signup.
        db.execute(
            "INSERT INTO trial_scans (scan_id,ip,repo_url,created_at)"
            " VALUES (?, 'testclient', 'https://github.com/acme/x',"
            " '2020-03-10T10:00:00+00:00')", (f"scan{uid}0",))
        db.execute(
            "INSERT INTO organizations (id,name,plan,status,created_at)"
            " VALUES (?,'BraimSec Trial (system)','free','active',"
            " '2020-03-01T10:00:00+00:00')", (f"kpi{uid}trial",))
        db.commit()
    finally:
        db.close()
    yield uid, org_a, org_b
    db = get_db()
    try:
        db.execute("DELETE FROM analytics_events WHERE visitor_id LIKE ?",
                   (f"kpi{uid}%",))
        db.execute("DELETE FROM invoices WHERE org_id IN (?,?)",
                   (org_a, org_b))
        db.execute("DELETE FROM subscriptions WHERE org_id=?", (org_b,))
        db.execute("DELETE FROM trial_scans WHERE scan_id=?",
                   (f"scan{uid}0",))
        db.execute("DELETE FROM scans WHERE org_id=?", (org_a,))
        db.execute("DELETE FROM organizations WHERE id IN (?,?,?)",
                   (org_a, org_b, f"kpi{uid}trial"))
        db.commit()
    finally:
        db.close()


def test_kpi_math_paid_not_trial(seeded):
    d = kpimod.monthly_kpis(MONTH)
    c = d["current"]
    assert c["visitors"] >= 4 and c["signups"] >= 2
    assert c["signup_rate"] == pytest.approx(
        c["signups"] / c["visitors"])
    assert c["paid_customers"] >= 1  # org_a; trialing org_b excluded
    assert c["retention"]["sufficient_data"] is True
    assert c["retention"]["rate"] == pytest.approx(
        c["retention"]["retained"] / c["retention"]["previous_paid"])
    assert c["scan_duration_seconds"]["median"] == pytest.approx(120)
    assert c["operating_cost"]["per_paid_customer_usd"] is not None
    # Funnel: visitors -> trial scan started/completed -> signup -> paid.
    f = c["funnel"]
    assert f["visitors"] == c["visitors"] >= 4
    assert f["scan_started"] >= 1 and f["scan_completed"] >= 1
    assert f["signups"] == c["signups"] == 2  # trial system org excluded
    assert f["paid"] >= 1  # new paid in month; trialing org excluded
    assert f["rates"]["visitor_to_scan"] == pytest.approx(
        f["scan_started"] / f["visitors"])
    assert f["rates"]["scan_completion"] == pytest.approx(
        f["scan_completed"] / f["scan_started"])
    assert f["sufficient_data"] is True
    assert c["scans_started"] >= 2 and c["scans_completed"] >= 2
    assert d["accuracy"]["available"] is True
    assert 0 <= d["accuracy"]["recall"] <= 1


def test_zero_division_is_none_not_zero_percent():
    d = kpimod.monthly_kpis("2019-01")
    c = d["current"]
    if c["visitors"] == 0:
        assert c["signup_rate"] is None
    # Funnel rates with a zero denominator are None, never invented.
    assert c["funnel"]["rates"]["scan_completion"] is None
    if c["visitors"] == 0:
        assert c["funnel"]["rates"]["visitor_to_scan"] is None
        assert c["funnel"]["sufficient_data"] is False
    assert c["retention"]["rate"] is None
    assert c["retention"]["sufficient_data"] is False
    assert c["operating_cost"]["per_paid_customer_usd"] is None


def test_goals_editable_and_validated():
    before = kpimod.get_goals()
    try:
        out = kpimod.set_goals({"signup_rate": 0.07})
        assert out["signup_rate"] == pytest.approx(0.07)
        with pytest.raises(ValueError):
            kpimod.set_goals({"signup_rate": 1.5})
        with pytest.raises(ValueError):
            kpimod.set_goals({"nope": 1})
    finally:
        kpimod.set_goals({"signup_rate": before["signup_rate"]})


def test_kpi_endpoint_auth():
    assert client.get("/api/analytics/kpi").status_code in (401, 403)
    r = client.get(f"/api/analytics/kpi?month={MONTH}", headers=MASTER)
    assert r.status_code == 200
    assert r.json()["month"] == MONTH
    assert client.get("/api/analytics/kpi?month=garbage",
                      headers=MASTER).status_code == 400
    html = client.get("/analytics").text
    assert "kpi-cards" in html and "#050c1d" in html
    assert "funnel-cards" in html and "قمع الزوار" in html
