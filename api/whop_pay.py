"""Whop card subscription webhooks for BraimSec.

Whop products are live (Starter/Pro/Advanced, monthly). This module
auto-activates the BraimSec plan when Whop reports a succeeded payment,
mirroring the Paddle pattern (paddle_pay.py):

  POST /api/webhooks/whop   (public; secured by signature)
  - Standard Webhooks signature: headers webhook-id, webhook-timestamp,
    webhook-signature: "v1,<base64>". Signed material is
    "{webhook-id}.{webhook-timestamp}.{raw body}", HMAC-SHA256 keyed by
    the literal UTF-8 bytes of the whole ws_... secret (prefix included,
    never base64-decoded). Timestamp must be within 300s (replay window).
    Source: https://docs.whop.com/developer/guides/webhooks
  - 503 while WHOP_WEBHOOK_SECRET is unconfigured (fail closed; Whop
    retries for ~3 days, so configuring later still delivers).
  - Tier ALWAYS derives from the Whop-reported product_id via
    PRODUCT_MAP (what was actually bought) — never from metadata or
    any buyer claim. Unknown product_id is rejected, never fulfilled.
  - Org attribution: payment.succeeded carries customer_email. The org
    is the BraimSec account registered with that same email (users
    table, owner first), else an org named by that email (checkout
    orgs). Unknown email -> recorded as "unattributed" for manual
    activation; we never mint a phantom org or a key we cannot deliver.
  - Idempotent on the webhook event id (msg_...) and on the payment id
    for invoices (external_ref whop:<pay_id>).
  - membership.updated / membership.activated: cancel_at_period_end or
    a canceled/expired status cancels at period end (access continues
    until current_period_end, then run_expiry retires it); an active
    status re-syncs the period. Matched by membership_id stored as
    external_subscription_id at payment time.
  - refund.created / refund.updated: if the refunded payment maps to
    an issued invoice/org, the subscription is canceled at period end.
  - Anything else: ignored with 200 (no retry storm).

Deploy-time env:
  WHOP_WEBHOOK_SECRET  ws_... secret shown once when the webhook is
                       created in the Whop dashboard (Developer tab).
  WHOP_PRODUCT_MAP     optional JSON override:
                       {"prod_xxx": ["pro","monthly"], ...}
                       Defaults are the live BraimSec product ids.
"""
import base64
import hashlib
import hmac
import json
import os
import sys
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import billing  # noqa: E402
from database import get_db  # noqa: E402
from nowpayments_pay import CRYPTO_CATALOG  # noqa: E402

PLAN_FOR_TIER_CYCLE = {(t, c): plan for (t, c), (_usd, plan)
                       in CRYPTO_CATALOG.items()}
PRICE_FOR_TIER_CYCLE = {(t, c): usd for (t, c), (usd, _plan)
                        in CRYPTO_CATALOG.items()}

# Live Whop products (created 2026-12-21, store biz_fQnA11y6wVCZQL).
DEFAULT_PRODUCT_MAP = {
    "prod_yfP8dQIxTpvDt": ("starter", "monthly"),
    "prod_ififzs3xzpDus": ("pro", "monthly"),
    "prod_DjTG6wvVo4kld": ("advanced", "monthly"),
}

REPLAY_WINDOW_SECS = 300

CANCEL_STATUSES = ("canceled", "cancelled", "expired", "inactive",
                   "past_due_canceled")


def _now():
    return datetime.now(timezone.utc).isoformat()


def product_map():
    """WHOP_PRODUCT_MAP env override, else the live defaults."""
    raw = os.environ.get("WHOP_PRODUCT_MAP", "").strip()
    if not raw:
        return dict(DEFAULT_PRODUCT_MAP)
    try:
        data = json.loads(raw)
    except Exception:
        return {}
    out = {}
    if isinstance(data, dict):
        for pid, tc in data.items():
            if (isinstance(tc, (list, tuple)) and len(tc) == 2
                    and (str(tc[0]), str(tc[1])) in PLAN_FOR_TIER_CYCLE):
                out[str(pid)] = (str(tc[0]), str(tc[1]))
    return out


def verify_webhook_signature(raw_body: bytes, headers, secret: str,
                             max_age_secs: int = REPLAY_WINDOW_SECS) -> bool:
    """Verify a Standard Webhooks signature the Whop way.

    Key = literal UTF-8 bytes of the whole ws_... secret. Signed
    material = "{webhook-id}.{webhook-timestamp}.{raw body}".
    Header = space-separated "v1,<base64>" entries; any v1 may match.
    """
    if not secret or raw_body is None:
        return False
    try:
        msg_id = headers.get("webhook-id")
        ts_str = headers.get("webhook-timestamp")
        sig_header = headers.get("webhook-signature")
    except AttributeError:
        return False
    if not msg_id or not ts_str or not sig_header:
        return False
    try:
        age = abs(int(time.time()) - int(ts_str))
    except (TypeError, ValueError):
        return False
    if age > max_age_secs:
        return False
    signed = f"{msg_id}.{ts_str}.".encode() + raw_body
    expected = base64.b64encode(
        hmac.new(secret.encode(), signed, hashlib.sha256).digest()
    ).decode()
    for entry in str(sig_header).split(" "):
        version, _, sig = entry.partition(",")
        if version == "v1" and sig and hmac.compare_digest(expected, sig):
            return True
    return False


def init_whop_tables():
    db = get_db()
    try:
        db.execute(
            """CREATE TABLE IF NOT EXISTS whop_events (
                   event_id        TEXT PRIMARY KEY,
                   event_type      TEXT NOT NULL,
                   org_id          TEXT,
                   membership_id   TEXT,
                   payment_id      TEXT,
                   verdict         TEXT NOT NULL DEFAULT 'received',
                   note            TEXT,
                   received_at     TEXT NOT NULL,
                   processed_at    TEXT
               )""")
        db.commit()
    finally:
        db.close()


def _record_event(event_id, event_type):
    init_whop_tables()
    db = get_db()
    try:
        db.execute(
            """INSERT OR IGNORE INTO whop_events
               (event_id, event_type, verdict, received_at, processed_at)
               VALUES (?,?, 'received', ?, ?)""",
            (str(event_id), event_type, _now(), _now()))
        db.commit()
        return db.total_changes > 0
    finally:
        db.close()


def _update_event(event_id, verdict, note, org_id=None,
                  membership_id=None, payment_id=None):
    db = get_db()
    try:
        db.execute(
            """UPDATE whop_events SET verdict=?, note=?,
                   org_id=COALESCE(?, org_id),
                   membership_id=COALESCE(?, membership_id),
                   payment_id=COALESCE(?, payment_id),
                   processed_at=?
               WHERE event_id=?""",
            (verdict, note if isinstance(note, str) else json.dumps(note),
             org_id, membership_id, payment_id, _now(), str(event_id)))
        db.commit()
    finally:
        db.close()


def find_org_by_customer_email(email):
    """Org for a Whop buyer email: registered account owner first,
    then an org named by that email (checkout-created orgs)."""
    email_n = str(email or "").strip().lower()
    if not email_n or "@" not in email_n:
        return None
    db = get_db()
    try:
        try:
            row = db.execute(
                """SELECT u.org_id AS org_id FROM users u
                   JOIN organizations o ON o.id = u.org_id
                   WHERE u.email=? AND o.status='active'
                   ORDER BY CASE u.role WHEN 'owner' THEN 0 ELSE 1 END
                   LIMIT 1""", (email_n,)).fetchone()
            if row:
                return row["org_id"]
        except Exception:  # users table may not exist in minimal DBs
            pass
        row = db.execute(
            "SELECT id FROM organizations WHERE lower(name)=? "
            "AND status='active' ORDER BY created_at LIMIT 1",
            (email_n,)).fetchone()
        return row["id"] if row else None
    finally:
        db.close()


def _org_by_membership(membership_id):
    if not membership_id:
        return None
    db = get_db()
    try:
        row = db.execute(
            """SELECT org_id FROM subscriptions
               WHERE payment_provider='whop'
                 AND external_subscription_id=? LIMIT 1""",
            (str(membership_id),)).fetchone()
        return row["org_id"] if row else None
    finally:
        db.close()


def _product_id_of(data):
    pid = data.get("product_id")
    if pid:
        return str(pid)
    prod = data.get("product")
    if isinstance(prod, dict) and prod.get("id"):
        return str(prod["id"])
    for item in data.get("line_items") or []:
        if isinstance(item, dict) and item.get("product_id"):
            return str(item["product_id"])
    return None


def _amount_cents(data):
    for key in ("total", "usd_total", "presentment_total", "subtotal"):
        val = data.get(key)
        if isinstance(val, dict) and val.get("amount") is not None:
            try:
                return int(round(float(val["amount"]) * 100))
            except (TypeError, ValueError):
                continue
    return None


def _period_end(data, cycle):
    for key in ("current_period_end", "expires_at", "renews_at"):
        if data.get(key):
            return str(data[key])
    days = 365 if cycle == "annual" else 30
    return (datetime.now(timezone.utc) + timedelta(days=days)).isoformat()


def _fulfill_payment(event_id, data):
    product_id = _product_id_of(data)
    paid_tc = product_map().get(str(product_id)) if product_id else None
    if not paid_tc:
        _update_event(event_id, "reject",
                      f"unmapped or missing Whop product_id: {product_id}")
        return ("reject", "unmapped product")
    tier, cycle = paid_tc
    amount = _amount_cents(data)
    catalog_cents = PRICE_FOR_TIER_CYCLE[(tier, cycle)] * 100
    if amount is not None and amount < catalog_cents:
        _update_event(event_id, "reject",
                      f"amount {amount} below catalog {catalog_cents}")
        return ("reject", "amount below catalog")
    email = data.get("customer_email")
    org_id = find_org_by_customer_email(email)
    payment_id = str(data.get("id") or "") or None
    membership_id = str(data.get("membership_id") or "") or None
    if not org_id:
        # Paid, but no BraimSec account with that email: keep the record
        # for manual activation. Never mint an undeliverable org/key.
        _update_event(event_id, "unattributed",
                      f"no BraimSec account for buyer email; "
                      f"tier={tier} payment={payment_id}",
                      membership_id=membership_id, payment_id=payment_id)
        return ("unattributed", tier)
    billing.set_subscription_plan(
        org_id, PLAN_FOR_TIER_CYCLE[(tier, cycle)], "active",
        provider="whop", external_id=membership_id,
        period_end=_period_end(data, cycle))
    note = "activated"
    try:
        from invoices import issue_invoice
        inv = issue_invoice(
            org_id, tier, cycle, "whop",
            amount_cents=amount if amount is not None else None,
            external_ref="whop:" + payment_id if payment_id else None,
            period_end=_period_end(data, cycle))
        note = inv["number"]
    except Exception:  # receipt failure must not undo activation
        pass
    _update_event(event_id, "fulfilled", note, org_id=org_id,
                  membership_id=membership_id, payment_id=payment_id)
    return ("fulfilled", {"org_id": org_id, "plan": tier,
                          "status": "active"})


def _fulfill_membership(event_id, data):
    membership_id = str(data.get("id") or "") or None
    org_id = _org_by_membership(membership_id)
    if not org_id:
        _update_event(event_id, "unattributed",
                      "membership not linked to an org yet",
                      membership_id=membership_id)
        return ("unattributed", "membership")
    status = str(data.get("status", "")).lower()
    if data.get("cancel_at_period_end") or status in CANCEL_STATUSES:
        billing.cancel_subscription(org_id)
        _update_event(event_id, "fulfilled", "canceled-at-period-end",
                      org_id=org_id, membership_id=membership_id)
        return ("fulfilled", {"org_id": org_id, "status": "canceled"})
    if status in ("active", "trialing"):
        product_id = _product_id_of(data)
        paid_tc = product_map().get(str(product_id)) if product_id else None
        if paid_tc:
            tier, cycle = paid_tc
            billing.set_subscription_plan(
                org_id, PLAN_FOR_TIER_CYCLE[(tier, cycle)],
                "trialing" if status == "trialing" else "active",
                provider="whop", external_id=membership_id,
                period_end=_period_end(data, cycle))
        _update_event(event_id, "fulfilled", f"membership {status}",
                      org_id=org_id, membership_id=membership_id)
        return ("fulfilled", {"org_id": org_id, "status": status})
    _update_event(event_id, "ignore", f"membership status {status!r}",
                  org_id=org_id, membership_id=membership_id)
    return ("ignore", status)


def _fulfill_refund(event_id, data):
    payment_id = None
    for key in ("payment_id", "original_payment_id"):
        if data.get(key):
            payment_id = str(data[key])
            break
    if not payment_id and isinstance(data.get("payment"), dict):
        payment_id = str(data["payment"].get("id") or "") or None
    org_id = None
    if payment_id:
        db = get_db()
        try:
            try:
                row = db.execute(
                    "SELECT org_id FROM invoices WHERE external_ref=?",
                    ("whop:" + payment_id,)).fetchone()
                org_id = row["org_id"] if row else None
            except Exception:
                org_id = None
        finally:
            db.close()
    if not org_id:
        _update_event(event_id, "unattributed",
                      "refund payment not matched to an invoice",
                      payment_id=payment_id)
        return ("unattributed", "refund")
    billing.cancel_subscription(org_id)
    _update_event(event_id, "fulfilled", "refund: canceled-at-period-end",
                  org_id=org_id, payment_id=payment_id)
    return ("fulfilled", {"org_id": org_id, "status": "canceled"})


def fulfill_event(event):
    """Apply a verified Whop event. Idempotent on event id."""
    if not isinstance(event, dict):
        return ("reject", "event is not a JSON object")
    event_id = event.get("id")
    event_type = event.get("type") or ""
    if not event_id:
        return ("reject", "missing event id")
    if not _record_event(str(event_id), event_type):
        return ("duplicate", str(event_id))
    data = event.get("data") or {}
    if not isinstance(data, dict):
        _update_event(event_id, "reject", "missing data object")
        return ("reject", "missing data")
    if event_type == "payment.succeeded":
        return _fulfill_payment(str(event_id), data)
    if event_type in ("membership.activated", "membership.updated"):
        return _fulfill_membership(str(event_id), data)
    if event_type in ("refund.created", "refund.updated"):
        return _fulfill_refund(str(event_id), data)
    _update_event(event_id, "ignore", f"unhandled event type: {event_type}")
    return ("ignore", event_type)


def get_event(event_id):
    init_whop_tables()
    db = get_db()
    try:
        row = db.execute("SELECT * FROM whop_events WHERE event_id=?",
                         (str(event_id),)).fetchone()
        return dict(row) if row else None
    finally:
        db.close()
