"""Invoices, subscription management, trial countdown, Paddle receipts."""
import json
import os
import sys
import tempfile

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-invoices-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-invoices-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import invoices as invmod  # noqa: E402
import main  # noqa: E402
import paddle_pay as pp  # noqa: E402
from billing import (cancel_subscription, create_org, get_subscription,  # noqa: E402
                     provision_key, resume_subscription, seed_plans,
                     start_trial)
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
client = TestClient(main.app)
_orgs = []


@pytest.fixture(autouse=True)
def _cleanup():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()
    if _orgs:
        invmod.init_invoice_tables()
        pp.init_paddle_tables()
        db = get_db()
        try:
            q = ",".join("?" * len(_orgs))
            for table in ("invoices", "paddle_events", "audit_log",
                          "subscriptions", "api_keys", "usage_ledger"):
                try:
                    db.execute(
                        f"DELETE FROM {table} WHERE org_id IN ({q})",
                        tuple(_orgs))
                except Exception:  # noqa: BLE001
                    pass
            db.execute(f"DELETE FROM organizations WHERE id IN ({q})",
                       tuple(_orgs))
            db.commit()
        finally:
            db.close()
        _orgs.clear()


def _org(plan="free"):
    org_id = create_org(f"InvCo_{os.urandom(4).hex()}", plan=plan)
    _orgs.append(org_id)
    return org_id


def _key(org_id):
    return {"X-API-Key": provision_key(org_id, name="t", role="owner")}


def test_public_catalog_matches_pricing_page():
    plans = {p["plan_id"]: p for p in
             client.get("/api/plans").json()}
    assert plans["starter"]["monthly_price_cents"] == 1000
    assert plans["starter"]["scan_quota"] == 100
    assert plans["pro"]["monthly_price_cents"] == 4000
    assert plans["pro"]["scan_quota"] == 1000
    assert plans["pro"]["max_projects"] == 10
    assert plans["advanced"]["monthly_price_cents"] == 12000
    assert plans["advanced"]["scan_quota"] == 10000


def test_whish_activation_issues_invoice_once():
    org = _org()
    master = {"X-API-Key": main.API_KEY}
    body = {"org_id": org, "tier": "pro", "cycle": "monthly",
            "ref": "whish-ref-1"}
    r = client.post("/api/admin/whish-activate", json=body, headers=master)
    assert r.status_code == 200, r.text
    inv = r.json()["invoice"]
    assert inv["amount_cents"] == 4000
    assert inv["payment_method"] == "whish"
    assert get_subscription(org)["plan_id"] == "pro"
    end1 = get_subscription(org)["current_period_end"]
    r2 = client.post("/api/admin/whish-activate", json=body,
                     headers=master)
    assert r2.json()["duplicate"] is True
    assert r2.json()["invoice"]["id"] == inv["id"]
    assert get_subscription(org)["current_period_end"] == end1
    # customer sees + downloads own invoice; other org cannot
    h = _key(org)
    lst = client.get("/api/invoices", headers=h).json()["invoices"]
    assert [i["number"] for i in lst] == [inv["number"]]
    dl = client.get(f"/api/invoices/{inv['id']}/download", headers=h)
    assert dl.status_code == 200 and inv["number"] in dl.text
    other = _org()
    assert client.get(f"/api/invoices/{inv['id']}/download",
                      headers=_key(other)).status_code == 404
    assert client.get("/api/invoices").status_code == 401


def test_whish_activate_owner_only():
    org = _org()
    r = client.post("/api/admin/whish-activate",
                    json={"org_id": org, "tier": "pro",
                          "cycle": "monthly"},
                    headers=_key(org))
    assert r.status_code == 403


def test_invoice_refuses_underpayment_and_unknown_tier():
    org = _org()
    with pytest.raises(ValueError):
        invmod.issue_invoice(org, "pro", "monthly", "whish",
                             amount_cents=100)
    with pytest.raises(ValueError):
        invmod.issue_invoice(org, "gold", "monthly", "whish")
    assert invmod.list_invoices(org) == []


def test_trial_countdown_and_subscription_view():
    org = _org()
    start_trial(org, "pro", days=7)
    r = client.get("/api/subscription", headers=_key(org))
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "trialing"
    assert body["trial_days_remaining"] == 7
    assert body["trial_ends_at"]
    assert body["renewal_date"] == body["current_period_end"]
    assert body["payment_methods"]["whish"]["available"] is True
    # card state is honest: live only if fully configured in env
    card = body["payment_methods"]["card"]
    assert card["available"] == (card["status"] == "live")


def test_cancel_then_resume_and_change_request():
    org = _org()
    start_trial(org, "pro", days=7)
    h = _key(org)
    r = client.post("/api/subscription/cancel", headers=h)
    assert r.status_code == 200
    sub = client.get("/api/subscription", headers=h).json()
    assert sub["can_resume"] is True
    r = client.post("/api/subscription/resume", headers=h)
    assert r.status_code == 200 and r.json()["status"] == "trialing"
    # change request does not change the plan before payment
    r = client.post("/api/subscription/change",
                    json={"tier": "advanced", "cycle": "annual"},
                    headers=h)
    assert r.status_code == 200, r.text
    assert r.json()["changed"] is False
    assert r.json()["requested"]["amount_usd"] == 1200
    assert get_subscription(org)["plan_id"] == "pro"
    assert client.post("/api/subscription/change",
                       json={"tier": "gold"}, headers=h).status_code == 400


def test_resume_after_period_end_refused():
    org = _org()
    start_trial(org, "pro", days=7)
    cancel_subscription(org)
    db = get_db()
    try:
        db.execute("UPDATE subscriptions SET current_period_end="
                   "'2020-01-01T00:00:00+00:00' WHERE org_id=?", (org,))
        db.commit()
    finally:
        db.close()
    with pytest.raises(ValueError):
        resume_subscription(org)


def test_paddle_transaction_completed_issues_invoice(monkeypatch):
    org = _org()
    monkeypatch.setenv("PADDLE_PRICE_MAP", json.dumps(
        {"pri_t_pm": ["pro", "monthly"]}))
    event = {
        "event_id": "evt_txn_" + os.urandom(4).hex(),
        "event_type": "transaction.completed",
        "data": {
            "id": "txn_1",
            "custom_data": {"org_id": org, "tier": "pro",
                            "cycle": "monthly"},
            "items": [{"price": {"id": "pri_t_pm"}}],
            "details": {"totals": {"grand_total": "4000"}},
            "billing_period": {"starts_at": "2026-12-20T00:00:00Z",
                               "ends_at": "2027-01-20T00:00:00Z"},
        },
    }
    verdict, note = pp.fulfill_event(event)
    assert verdict == "fulfilled", note
    invs = invmod.list_invoices(org)
    assert len(invs) == 1 and invs[0]["payment_method"] == "paddle"
    # replay is idempotent
    assert pp.fulfill_event(event)[0] == "duplicate"
    assert len(invmod.list_invoices(org)) == 1
    # unknown org: no invoice minted
    event2 = json.loads(json.dumps(event))
    event2["event_id"] = "evt_txn_" + os.urandom(4).hex()
    event2["data"]["custom_data"]["org_id"] = "org_nope"
    pp.fulfill_event(event2)
    assert len(invmod.list_invoices(org)) == 1


def test_invoices_owner_only_not_member_viewer_admin():
    """Billing documents: owner role only (verified 2026-12-20)."""
    org = _org(plan="pro")
    inv = invmod.issue_invoice(
        org, tier="pro", cycle="monthly", amount_cents=4000,
        payment_method="whish", external_ref="role-gate-" + os.urandom(4).hex())
    for role in ("viewer", "member", "admin"):
        h = {"X-API-Key": provision_key(org, name=role, role=role)}
        assert client.get("/api/invoices", headers=h).status_code == 403, role
        assert client.get(f"/api/invoices/{inv['id']}/download",
                          headers=h).status_code == 403, role
    h = _key(org)
    assert client.get("/api/invoices", headers=h).status_code == 200
    assert client.get(f"/api/invoices/{inv['id']}/download",
                      headers=h).status_code == 200
