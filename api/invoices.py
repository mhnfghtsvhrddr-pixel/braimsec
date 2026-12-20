"""Invoices/receipts for confirmed BraimSec payments.

An invoice row is created ONLY for a payment that actually happened:
a Whish transfer the owner verified and activated manually, or a
Paddle transaction.completed webhook (once card checkout is live).
No invoice is ever minted for a trial, a plan change request, or an
unpaid checkout. Issuance is idempotent on external_ref so webhook
retries and double-clicks cannot duplicate a receipt.
"""
import html
import os
import sys
import uuid
from datetime import datetime, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from database import get_db  # noqa: E402

# Public tiers: (tier, cycle) -> (amount_cents, internal plan_id).
# Single public price list: Starter $10/$100, Pro $40/$400,
# Advanced $120/$1200. Annual is exactly two months free.
PUBLIC_TIERS = {
    ("starter", "monthly"): (1000, "starter"),
    ("starter", "annual"): (10000, "starter"),
    ("pro", "monthly"): (4000, "pro"),
    ("pro", "annual"): (40000, "pro"),
    ("advanced", "monthly"): (12000, "advanced"),
    ("advanced", "annual"): (120000, "advanced"),
}
TIER_NAMES = {"starter": "Starter", "pro": "Pro", "advanced": "Advanced"}


def _now():
    return datetime.now(timezone.utc).isoformat()


def init_invoice_tables():
    db = get_db()
    try:
        db.execute(
            """CREATE TABLE IF NOT EXISTS invoices (
                   id TEXT PRIMARY KEY,
                   number TEXT NOT NULL UNIQUE,
                   org_id TEXT NOT NULL REFERENCES organizations(id),
                   tier TEXT NOT NULL,
                   cycle TEXT NOT NULL,
                   plan_id TEXT NOT NULL,
                   amount_cents INTEGER NOT NULL,
                   currency TEXT NOT NULL DEFAULT 'USD',
                   payment_method TEXT NOT NULL,
                   status TEXT NOT NULL DEFAULT 'paid',
                   external_ref TEXT UNIQUE,
                   period_start TEXT,
                   period_end TEXT,
                   issued_at TEXT NOT NULL
               )""")
        db.execute(
            "CREATE INDEX IF NOT EXISTS idx_invoices_org"
            " ON invoices(org_id, issued_at DESC)")
        db.commit()
    finally:
        db.close()


def issue_invoice(org_id, tier, cycle, payment_method, amount_cents=None,
                  external_ref=None, period_start=None, period_end=None):
    """Create a paid invoice; returns the row dict.

    amount_cents defaults to the public catalog price for tier/cycle.
    A mismatched explicit amount is refused: the receipt must match
    what the plan actually costs (Paddle tax-inclusive totals pass
    their reported amount only when it is >= catalog; see caller).
    Idempotent on external_ref.
    """
    key = (str(tier), str(cycle))
    if key not in PUBLIC_TIERS:
        raise ValueError(f"Unknown tier/cycle: {tier}/{cycle}")
    catalog_cents, plan_id = PUBLIC_TIERS[key]
    if amount_cents is None:
        amount_cents = catalog_cents
    amount_cents = int(amount_cents)
    if amount_cents < catalog_cents:
        raise ValueError(
            f"Amount {amount_cents} below catalog price {catalog_cents}"
            f" for {tier}/{cycle}")
    init_invoice_tables()
    db = get_db()
    try:
        org = db.execute(
            "SELECT id FROM organizations WHERE id=? AND status='active'",
            (org_id,)).fetchone()
        if not org:
            raise KeyError(f"No active org: {org_id}")
        if external_ref:
            row = db.execute(
                "SELECT * FROM invoices WHERE external_ref=?",
                (str(external_ref),)).fetchone()
            if row:
                return dict(row)
        now = _now()
        number = "BS-INV-" + now[:10].replace("-", "") + "-" \
            + uuid.uuid4().hex[:6].upper()
        inv_id = "inv_" + uuid.uuid4().hex[:16]
        db.execute(
            """INSERT INTO invoices (id, number, org_id, tier, cycle,
                   plan_id, amount_cents, currency, payment_method,
                   status, external_ref, period_start, period_end,
                   issued_at)
               VALUES (?,?,?,?,?,?,?,?,?,'paid',?,?,?,?)""",
            (inv_id, number, org_id, tier, cycle, plan_id, amount_cents,
             "USD", payment_method,
             str(external_ref) if external_ref else None,
             period_start, period_end, now))
        db.commit()
        row = db.execute("SELECT * FROM invoices WHERE id=?",
                         (inv_id,)).fetchone()
        return dict(row)
    finally:
        db.close()


def list_invoices(org_id):
    init_invoice_tables()
    db = get_db()
    try:
        rows = db.execute(
            "SELECT * FROM invoices WHERE org_id=?"
            " ORDER BY issued_at DESC", (org_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        db.close()


def get_invoice(org_id, invoice_id):
    """Org-scoped lookup: another org's invoice is invisible (None)."""
    init_invoice_tables()
    db = get_db()
    try:
        row = db.execute(
            "SELECT * FROM invoices WHERE id=? AND org_id=?",
            (invoice_id, org_id)).fetchone()
        return dict(row) if row else None
    finally:
        db.close()


def render_invoice_html(inv, org_name=""):
    """Printable receipt (HTML). All values escaped."""
    e = html.escape
    amount = f"${inv['amount_cents'] / 100:,.2f}"
    plan = TIER_NAMES.get(inv["tier"], inv["tier"])
    rows = [
        ("Invoice / فاتورة", inv["number"]),
        ("Date / التاريخ", (inv["issued_at"] or "")[:10]),
        ("Customer / العميل", org_name or inv["org_id"]),
        ("Plan / الخطة", f"BraimSec {plan} ({inv['cycle']})"),
        ("Payment method / طريقة الدفع", inv["payment_method"]),
        ("Status / الحالة", inv["status"]),
    ]
    if inv.get("period_start") and inv.get("period_end"):
        rows.append(("Period / الفترة",
                     f"{inv['period_start'][:10]} → "
                     f"{inv['period_end'][:10]}"))
    body = "".join(
        f"<tr><td>{e(str(k))}</td><td>{e(str(v))}</td></tr>"
        for k, v in rows)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>{e(inv['number'])} — BraimSec invoice</title>
<style>body{{font-family:system-ui,sans-serif;max-width:640px;
margin:40px auto;padding:0 20px;color:#111}}
h1{{font-size:22px}}table{{width:100%;border-collapse:collapse}}
td{{padding:10px 8px;border-bottom:1px solid #ddd}}
td:first-child{{color:#555;width:45%}}
.total{{font-size:20px;font-weight:700;text-align:right;margin-top:16px}}
.note{{color:#555;font-size:13px;margin-top:24px}}
@media print{{button{{display:none}}}}</style></head>
<body><h1>BraimSec — Invoice / فاتورة</h1>
<table>{body}</table>
<p class="total">Total paid / المجموع المدفوع: {e(amount)} USD</p>
<p class="note">Issued by Braim (BraimSec), Lebanon.
support@braimsec.world · braimsec.world</p>
<button onclick="window.print()">Print / Save as PDF</button>
</body></html>"""
