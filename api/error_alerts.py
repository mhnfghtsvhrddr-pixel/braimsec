"""Lightweight critical-error alerting (log-based, no paid service).

A ``logging.Handler`` that emails/Telegrams the owner org's configured
alert channels when an ERROR-or-worse log record fires anywhere in the
API or worker. This is the poor-man's Sentry: no new account, no SDK,
just the existing Brevo/SMTP + Telegram channels Mahmoud already manages
in the dashboard (alert emails + Telegram chats of the owner org).

Anti-spam, three layers:

- Per-fingerprint throttle persisted in ``owner_alert_throttle``
  (same table the scan-failure/backup alerts use): the same
  logger+message template alerts at most once per cooldown
  (``BRAIMSEC_ERROR_ALERT_COOLDOWN_S``, default 3600s), across
  processes/restarts.
- A global cap: at most ``BRAIMSEC_ERROR_ALERT_MAX_PER_HOUR``
  (default 10) distinct fingerprints alert per hour, so an outage
  with many distinct errors cannot flood the inbox.
- Re-entrancy guard + logger denylist: a failure *inside* alert
  delivery never triggers another alert.

Only enabled alert emails are used (dashboard opt-out respected).
Message text is secret-masked and truncated; tracebacks are capped.
Everything here is best-effort: ``emit`` never raises.
"""

import hashlib
import html
import logging
import os
import threading
import time
from datetime import datetime, timezone

log = logging.getLogger("braimsec.error_alerts")

# Loggers whose errors must never alert (delivery machinery itself and
# this module): alerting on them would recurse or double-report.
_SKIP_LOGGERS = ("braimsec.error_alerts", "braimsec.email_alerts",
                 "braimsec.telegram_alerts",
                 "braimsec.slack_alerts", "braimsec.teams_alerts", "braimsec.fanout")

_local = threading.local()
_installed = False
_install_lock = threading.Lock()


def _cooldown_s() -> int:
    try:
        return max(0, int(os.environ.get(
            "BRAIMSEC_ERROR_ALERT_COOLDOWN_S", "3600")))
    except ValueError:
        return 3600


def _max_per_hour() -> int:
    try:
        return max(0, int(os.environ.get(
            "BRAIMSEC_ERROR_ALERT_MAX_PER_HOUR", "10")))
    except ValueError:
        return 10


def _enabled() -> bool:
    return (os.environ.get("BRAIMSEC_ERROR_ALERTS", "1").strip()
            not in ("0", "false", "no"))


def fingerprint(record: logging.LogRecord) -> str:
    """Stable id for (logger, message template, level).

    Uses the unformatted ``record.msg`` template when it is a string so
    the same error with different ids/paths throttles as one.
    """
    template = record.msg if isinstance(record.msg, str) else str(record.msg)
    raw = f"{record.name}|{record.levelname}|{template[:300]}"
    return "error:" + hashlib.sha256(raw.encode()).hexdigest()[:24]


def _due_and_stamp(event: str) -> bool:
    """True (and stamps) when `event` may alert now.

    Enforces the per-fingerprint cooldown and the global hourly cap
    against ``owner_alert_throttle``. Fail-closed on DB trouble for
    the cap check is wrong (a DB outage is exactly when we must
    alert), so DB errors mean "due" — the in-process guard below
    still prevents a tight loop.
    """
    try:
        from database import get_db  # noqa: E402
        db = get_db()
        try:
            db.execute(
                "CREATE TABLE IF NOT EXISTS owner_alert_throttle ("
                "event TEXT PRIMARY KEY, last_sent_at TEXT NOT NULL)")
            now = datetime.now(timezone.utc)
            row = db.execute(
                "SELECT last_sent_at FROM owner_alert_throttle"
                " WHERE event=?", (event,)).fetchone()
            if row and row["last_sent_at"]:
                try:
                    last = datetime.fromisoformat(row["last_sent_at"])
                    if last.tzinfo is None:
                        last = last.replace(tzinfo=timezone.utc)
                    if (now - last).total_seconds() < _cooldown_s():
                        return False
                except ValueError:
                    pass
            cap = _max_per_hour()
            if cap:
                hour_ago = datetime.fromtimestamp(
                    now.timestamp() - 3600, tz=timezone.utc).isoformat()
                recent = db.execute(
                    "SELECT COUNT(*) c FROM owner_alert_throttle"
                    " WHERE event LIKE 'error:%' AND last_sent_at>=?",
                    (hour_ago,)).fetchone()["c"]
                # The row for this fingerprint (if any) is outside its
                # cooldown, so it does not count against a fresh alert
                # unless it also fired within the hour (cooldown < 1h).
                if recent >= cap and not (
                        row and row["last_sent_at"]
                        and row["last_sent_at"] >= hour_ago):
                    return False
            db.execute(
                "INSERT INTO owner_alert_throttle(event, last_sent_at)"
                " VALUES(?,?) ON CONFLICT(event) DO UPDATE SET"
                " last_sent_at=excluded.last_sent_at",
                (event, now.isoformat()))
            db.commit()
            return True
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - alerting must not die with the DB
        return True


# In-process last-alert times: a second throttle layer that works even
# when the DB is the thing that is down.
_recent: dict[str, float] = {}
_recent_lock = threading.Lock()


def _in_process_due(event: str) -> bool:
    now = time.monotonic()
    with _recent_lock:
        last = _recent.get(event)
        if last is not None and now - last < _cooldown_s():
            return False
        _recent[event] = now
        if len(_recent) > 512:  # bound memory; oldest evicted first
            for key in sorted(_recent, key=_recent.get)[:256]:
                del _recent[key]
        return True


def send_owner_channels(subject: str, text: str,
                        telegram_prefix: str = "⚠️ ") -> bool:
    """Send to the owner org's enabled alert emails + Telegram chats.

    Returns True when at least one channel is configured. Never raises.
    Shared by the error handler and the trial-lead alert so the
    enabled/opt-out semantics stay identical everywhere.
    """
    from billing import OWNER_ORG_ID  # noqa: E402
    from email_alerts import get_org_emails, send_email, smtp_configured
    from telegram_alerts import (get_org_chats, send_telegram,
                                 telegram_configured)
    configured = False
    try:
        html_body = ("<p>" + html.escape(text).replace("\n", "<br>")
                     + "</p>")
        if smtp_configured():
            for row in get_org_emails(OWNER_ORG_ID):
                if not row.get("enabled", 1):
                    continue  # dashboard opt-out
                configured = True
                try:
                    send_email(row["email"], subject, text, html_body)
                except Exception:  # noqa: BLE001 - per-recipient
                    log.exception("owner alert email failed")
        if telegram_configured():
            for row in get_org_chats(OWNER_ORG_ID):
                configured = True
                try:
                    send_telegram(row["chat_id"], telegram_prefix + text)
                except Exception:  # noqa: BLE001 - per-recipient
                    log.exception("owner alert telegram failed")
    except Exception:  # noqa: BLE001 - alerting must never raise
        log.exception("owner alert dispatch crashed")
    return configured


def _format(record: logging.LogRecord) -> tuple[str, str]:
    from secret_mask import mask_secrets  # noqa: E402
    try:
        message = record.getMessage()
    except Exception:  # noqa: BLE001 - broken %-args must not kill emit
        message = str(record.msg)
    message = mask_secrets(message)[:1000]
    subject = (f"🚨 BraimSec {record.levelname}: "
               f"{message.splitlines()[0][:120] if message else record.name}")
    lines = [f"BraimSec critical error ({record.levelname})",
             f"logger: {record.name}",
             f"time: {datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat()}",
             "", message]
    if record.exc_info and record.exc_info[0] is not None:
        import traceback
        tb = "".join(traceback.format_exception(*record.exc_info))
        lines += ["", mask_secrets(tb)[-3000:]]
    return subject, "\n".join(lines)


class CriticalErrorAlertHandler(logging.Handler):
    """ERROR+ log records -> throttled owner alert (email/Telegram)."""

    def __init__(self, level=logging.ERROR):
        super().__init__(level=level)
        # Sender is an attribute so tests can fixture it without
        # touching SMTP/Telegram or the network.
        self.sender = send_owner_channels

    def emit(self, record: logging.LogRecord) -> None:
        try:
            if not _enabled():
                return
            if record.name.startswith(_SKIP_LOGGERS):
                return
            if getattr(_local, "alerting", False):
                return  # re-entrancy: delivery errors never re-alert
            event = fingerprint(record)
            if not _in_process_due(event):
                return
            if not _due_and_stamp(event):
                return
            subject, text = _format(record)
            _local.alerting = True
            try:
                self.sender(subject, text)
            finally:
                _local.alerting = False
        except Exception:  # noqa: BLE001 - a handler must never raise
            pass


def install_error_alert_handler() -> CriticalErrorAlertHandler | None:
    """Attach the handler to the root logger once (idempotent).

    Root attachment catches uvicorn/celery/app loggers alike; the
    fingerprint throttle keeps third-party noise from spamming.
    Returns the handler, or None when disabled by env.
    """
    global _installed
    if not _enabled():
        return None
    with _install_lock:
        root = logging.getLogger()
        for handler in root.handlers:
            if isinstance(handler, CriticalErrorAlertHandler):
                _installed = True
                return handler
        handler = CriticalErrorAlertHandler()
        root.addHandler(handler)
        _installed = True
        return handler
