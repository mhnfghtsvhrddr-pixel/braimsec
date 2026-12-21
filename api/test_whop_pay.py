"""Tests for the Whop card-subscription webhook integration."""
import base64
import hashlib
import hmac
import json
import os
import sys
import tempfile
import time

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-whop-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-whop-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import whop_pay as wp  # noqa: E402
from billing import create_org, get_subscription, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()

SECRET = "ws_testsecret0123456789abcdef"
client = TestClient(main.app)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("WHOP_WEBHOOK_SECRET", SECRET)
    monkeypatch.delenv("WHOP_PRODUCT_MAP", raising=False)
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


def _headers(raw: bytes, secret=SECRET, ts=None, msg_id=None):
    ts = int(time.time()) if ts is None else ts
    msg_id = msg_id or ("msg_" + os.urandom(6).hex())
    sig = base64.b64encode(hmac.new(
        secret.encode(), f"{msg_id}.{ts}.".encode() + raw,
        hashlib.sha256).digest()).decode()
    return {"webhook-id": msg_id, "webhook-timestamp": str(ts),
            "webhook-signature": f"v1,{sig}",
            "content-type": "application/json"}


def _org_with_email():
    email = f"buyer-{os.urandom(4).hex()}@example.com"
    org_id = create_org(email, plan="free")
    return org_id, email


def _payment(email, product_id="prod_ififzs3xzpDus", amount="40.00",
             event_id=None, payment_id=None, membership_id=None):
    return {
        "id": event_id or ("msg_" + os.urandom(6).hex()),
        "type": "payment.succeeded",
        "data": {
            "id": payment_id or ("pay_" + os.urandom(6).hex()),
            "membership_id": membership_id or ("mem_" + os.urandom(6).hex()),
            "product_id": product_id,
            "customer_email": email,
            "status": "paid",
            "total": {"amount": amount, "currency": "usd"},
        },
    }


def _post(event, secret=SECRET, ts=None):
    raw = json.dumps(event).encode()
    return client.post("/api/webhooks/whop", content=raw,
                       headers=_headers(raw, secret=secret, ts=ts))


def test_documented_signature_vector():
    # Official docs example (timestamp old -> widen window for the check).
    secret = "ws_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    body = b'{"type":"payment.succeeded"}'
    # Recompute with the documented id/ts; only checks our construction
    # matches HMAC over "{id}.{ts}.{body}" with the literal ws_ key.
    msg_id, ts = "msg_bQPHmO2eBnHYtWWuxAN9K3Xd", "1786381404"
    sig = base64.b64encode(hmac.new(
        secret.encode(), f"{msg_id}.{ts}.".encode() + body,
        hashlib.sha256).digest()).decode()
    headers = {"webhook-id": msg_id, "webhook-timestamp": ts,
               "webhook-signature": f"v1,{sig}"}
    assert wp.verify_webhook_signature(body, headers, secret,
                                       max_age_secs=10**10)
    assert not wp.verify_webhook_signature(body + b"x", headers, secret,
                                           max_age_secs=10**10)


def test_payment_activates_plan_and_invoice_idempotent():
    org_id, email = _org_with_email()
    event = _payment(email)
    r = _post(event)
    assert r.status_code == 200, r.text
    assert r.json()["verdict"] == "fulfilled"
    sub = get_subscription(org_id)
    assert sub["plan_id"] == "pro" and sub["status"] == "active"
    assert sub["payment_provider"] == "whop"
    db = get_db()
    inv = db.execute(
        "SELECT * FROM invoices WHERE external_ref=?",
        ("whop:" + event["data"]["id"],)).fetchall()
    db.close()
    assert len(inv) == 1 and inv[0]["amount_cents"] == 4000
    # Retry of the same delivery: duplicate, no second invoice.
    r2 = _post(event)
    assert r2.json()["verdict"] == "duplicate"
    db = get_db()
    n = db.execute("SELECT COUNT(*) c FROM invoices WHERE external_ref=?",
                   ("whop:" + event["data"]["id"],)).fetchone()["c"]
    db.close()
    assert n == 1


def test_tier_from_product_id_not_metadata():
    org_id, email = _org_with_email()
    event = _payment(email, product_id="prod_yfP8dQIxTpvDt",
                     amount="10.00")
    event["data"]["metadata"] = {"tier": "advanced"}
    assert _post(event).json()["verdict"] == "fulfilled"
    assert get_subscription(org_id)["plan_id"] == "starter"


def test_unknown_product_rejected():
    org_id, email = _org_with_email()
    event = _payment(email, product_id="prod_unknown", amount="40.00")
    assert _post(event).json()["verdict"] == "reject"
    assert get_subscription(org_id)["plan_id"] == "free"


def test_amount_below_catalog_rejected():
    org_id, email = _org_with_email()
    event = _payment(email, amount="1.00")
    assert _post(event).json()["verdict"] == "reject"
    assert get_subscription(org_id)["plan_id"] == "free"


def test_unknown_email_unattributed_no_phantom_org():
    event = _payment(f"nobody-{os.urandom(4).hex()}@example.com")
    r = _post(event)
    assert r.status_code == 200
    assert r.json()["verdict"] == "unattributed"
    row = wp.get_event(event["id"])
    assert row["verdict"] == "unattributed" and row["org_id"] is None


def test_bad_signature_400_and_stale_400():
    _org_id, email = _org_with_email()
    assert _post(_payment(email), secret="ws_wrong").status_code == 400
    assert _post(_payment(email),
                 ts=int(time.time()) - 3600).status_code == 400


def test_unconfigured_503(monkeypatch):
    monkeypatch.delenv("WHOP_WEBHOOK_SECRET", raising=False)
    _org_id, email = _org_with_email()
    assert _post(_payment(email)).status_code == 503


def test_membership_cancel_at_period_end():
    org_id, email = _org_with_email()
    mem = "mem_" + os.urandom(6).hex()
    assert _post(_payment(email, membership_id=mem)).json()["verdict"] \
        == "fulfilled"
    event = {"id": "msg_" + os.urandom(6).hex(),
             "type": "membership.updated",
             "data": {"id": mem, "status": "active",
                      "cancel_at_period_end": True,
                      "product_id": "prod_ififzs3xzpDus"}}
    assert _post(event).json()["verdict"] == "fulfilled"
    sub = get_subscription(org_id)
    assert sub["status"] == "canceled" and sub["plan_id"] == "pro"


def test_refund_cancels():
    org_id, email = _org_with_email()
    event = _payment(email)
    assert _post(event).json()["verdict"] == "fulfilled"
    refund = {"id": "msg_" + os.urandom(6).hex(),
              "type": "refund.created",
              "data": {"id": "ref_" + os.urandom(4).hex(),
                       "payment_id": event["data"]["id"]}}
    assert _post(refund).json()["verdict"] == "fulfilled"
    assert get_subscription(org_id)["status"] == "canceled"


def test_unhandled_event_ignored():
    event = {"id": "msg_" + os.urandom(6).hex(),
             "type": "product.updated", "data": {"id": "prod_x"}}
    r = _post(event)
    assert r.status_code == 200 and r.json()["verdict"] == "ignore"
