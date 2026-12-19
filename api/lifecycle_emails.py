#!/usr/bin/env python3
"""Unified lifecycle emails (welcome / trial-ending / cancel confirmation).

Same BraimSec identity and tone as the site: deep navy, one green accent,
friendly greeting, direct terms. Sending goes through email_alerts.send_email
(SMTP via BRAIMSEC_SMTP_*; From should be support@braimsec.world).

Honest state: until the operator configures SMTP (Brevo key pending),
nothing is delivered — each attempt is recorded in ``notifications`` as
``skipped`` so it is visible, never silently dropped, and starts working
the moment SMTP is configured. No message is ever sent from tests.
"""

import html as _html
import json
import logging
import time

from database import get_db
from email_alerts import send_email, smtp_configured

log = logging.getLogger("braimsec.lifecycle_emails")

SITE = "https://braimsec.world"
DASHBOARD = "https://api.braimsec.world/"
SUPPORT = "support@braimsec.world"

# kind -> (subject, heading, paragraphs). {trial_ends} filled when known.
_TEMPLATES = {
    "welcome": (
        "Welcome to BraimSec — your 7-day free trial has started",
        "Welcome to BraimSec",
        [
            "Your account is ready and your 7-day free Pro trial has "
            "started. No card was taken, so nothing will be charged when "
            "the trial ends.",
            "First step: open the dashboard and run your first scan. "
            "A clean scan (no critical or high findings) earns an "
            "automatic, publicly verifiable security certificate.",
            "When the trial ends you simply return to free quotas and "
            "your data is kept. Cancel any time in one step: dashboard, "
            "Billing tab, “Cancel subscription”.",
        ],
    ),
    "trial_ending": (
        "Your BraimSec trial ends soon{trial_ends_suffix}",
        "Your trial is ending soon",
        [
            "Your 7-day free Pro trial ends{trial_ends}. No card is on "
            "file, so nothing will be charged automatically.",
            "After it ends you return to free quotas and your data, "
            "scans and certificates are kept. To keep Pro limits, "
            "upgrade from the pricing page or message us on WhatsApp.",
            "Want to stop instead? One step: dashboard, Billing tab, "
            "“Cancel subscription” — it takes effect immediately.",
        ],
    ),
    "cancelled": (
        "Your BraimSec subscription is cancelled",
        "Cancellation confirmed",
        [
            "Your subscription has been cancelled, effective "
            "immediately. No further charges will be made.",
            "Access continues until the end of your current trial or "
            "period, then free quotas apply. Your data is kept unless "
            "you delete your account (dashboard, Billing tab, "
            "“Delete account & data”).",
            "Changed your mind? You can resubscribe any time from the "
            "pricing page.",
        ],
    ),
}

KINDS = tuple(_TEMPLATES)


def build_lifecycle_email(kind: str, trial_ends: str | None = None):
    """Return (subject, text, html) for a lifecycle kind. Pure function."""
    if kind not in _TEMPLATES:
        raise ValueError(f"unknown lifecycle email kind: {kind}")
    subject, heading, paras = _TEMPLATES[kind]
    ends = f" on {trial_ends}" if trial_ends else ""
    subject = subject.format(trial_ends_suffix=ends)
    paras = [p.format(trial_ends=ends) for p in paras]
    text = "\n\n".join(
        [heading, *paras,
         f"Dashboard: {DASHBOARD}",
         f"Pricing: {SITE}/pricing.html",
         f"Questions? {SUPPORT} or WhatsApp +961 76 084 582",
         "— BraimSec"])
    body = "".join(f"<p>{_html.escape(p)}</p>" for p in paras)
    html = (
        '<div style="font-family:Arial,sans-serif;background:#0a1120;'
        'color:#e6edf3;padding:32px;border-radius:12px;max-width:560px">'
        '<p style="color:#3fb950;font-weight:bold;margin:0 0 8px">'
        'BraimSec</p>'
        f'<h1 style="font-size:22px;margin:0 0 16px">{_html.escape(heading)}</h1>'
        f"{body}"
        f'<p><a href="{DASHBOARD}" style="color:#3fb950">Open the '
        'dashboard</a> · '
        f'<a href="{SITE}/pricing.html" style="color:#3fb950">Pricing</a></p>'
        f'<p style="color:#8b98a9;font-size:13px">Questions? '
        f'<a href="mailto:{SUPPORT}" style="color:#8b98a9">{SUPPORT}</a>'
        ' · WhatsApp +961 76 084 582<br>'
        'Connection encrypted (HTTPS). Your code is deleted after '
        'scanning; only result summaries are kept.</p></div>')
    return subject, text, html


def send_lifecycle_email(org_id: str, email: str, kind: str,
                         trial_ends: str | None = None) -> dict:
    """Send (or record as skipped) one lifecycle email. Never raises."""
    subject, text, html = build_lifecycle_email(kind, trial_ends)
    now_iso = time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())
    if not smtp_configured():
        status, attempts, err = "skipped", 0, "SMTP not configured"
    else:
        ok, attempts, err = send_email(email, subject, text, html)
        status = "sent" if ok else "failed"
    db = get_db()
    try:
        db.execute(
            "INSERT INTO notifications (org_id, schedule_id, vcs_repo_id,"
            " scan_id, event, severity, new_count, webhook_url, channel,"
            " recipient, status, attempts, response_code, error, payload,"
            " created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (org_id, None, None, "", f"lifecycle.{kind}", "info", 0, "",
             "email", email, status, attempts, None, err,
             json.dumps({"subject": subject}, ensure_ascii=False), now_iso))
        db.commit()
    except Exception:  # noqa: BLE001 - lifecycle mail must not break flows
        log.exception("recording lifecycle email failed")
    finally:
        db.close()
    return {"kind": kind, "status": status, "attempts": attempts}


def notify_trials_ending(within_days: int = 2) -> dict:
    """Email owners whose trial ends within ``within_days`` (once each).

    Dedupe: skip orgs already recorded with a lifecycle.trial_ending
    notification (any status) in the last 6 days, so the daily beat task
    never nags. Owner email = the org's owner user.
    """
    db = get_db()
    try:
        rows = db.execute(
            "SELECT s.org_id, s.trial_ends_at, u.email FROM subscriptions s"
            " JOIN users u ON u.org_id = s.org_id AND u.role = 'owner'"
            " WHERE s.status = 'trialing' AND s.trial_ends_at IS NOT NULL"
            " AND s.trial_ends_at <= datetime('now', ?)"
            " AND s.trial_ends_at >= datetime('now')",
            (f"+{int(within_days)} days",)).fetchall()
        recent = {r["org_id"] for r in db.execute(
            "SELECT DISTINCT org_id FROM notifications"
            " WHERE event = 'lifecycle.trial_ending'"
            " AND datetime(replace(created_at,'T',' ')) >= datetime('now', '-6 days')").fetchall()}
    finally:
        db.close()
    sent = skipped = 0
    for r in rows:
        if r["org_id"] in recent:
            skipped += 1
            continue
        out = send_lifecycle_email(
            r["org_id"], r["email"], "trial_ending",
            trial_ends=(r["trial_ends_at"] or "")[:10])
        if out["status"] == "sent":
            sent += 1
        else:
            skipped += 1
    return {"candidates": len(rows), "sent": sent, "skipped": skipped}
