"""Durable background workers for BraimSec (Celery + Redis).

Replaces in-process FastAPI BackgroundTasks with a real queue:

- a worker crash or deploy no longer loses a running scan
- transient engine failures are retried with backoff
- horizontal scaling: run more ``celery -A tasks worker`` processes

Queue selection (read at call time, so tests can flip it)::

    BRAIMSEC_BROKER_URL set   -> enqueue via Celery (production)
    BRAIMSEC_BROKER_URL unset -> inline fallback (dev / temp backend)

The HTTP contract is unchanged: ``POST /api/scans`` still returns
``{"scan_id": ..., "status": "queued"}`` immediately; the client polls
``GET /api/scans/{scan_id}`` or receives a signed webhook.

Worker startup (from the ``api/`` directory)::

    celery -A tasks worker --loglevel=info --concurrency=2

The worker MUST share the filesystem with the API (scan targets are local
directories / extracted zips) and MUST see the same ``BRAIMSEC_DB``.
"""

import hashlib
import hmac
import html
import json
import logging
import os
import shutil
import sys
import tempfile
import time

from celery import Celery
from celery.exceptions import SoftTimeLimitExceeded

from ssrf_guard import safe_webhook_post

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "scanner"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "ai"))

from database import get_db  # noqa: E402
from audit import log_event  # noqa: E402
from billing import quota_check, record_usage  # noqa: E402
from secret_mask import mask_secrets  # noqa: E402


def _audit_scan_terminal(db, scan_id: str, action: str, detail: dict):
    """Audit-log a scan reaching a terminal state (worker context).

    Actor is 'system': the worker, not a key holder, closed the scan.
    Best-effort — a logging failure must not mask the scan outcome.
    """
    try:
        row = db.execute("SELECT org_id FROM scans WHERE id=?",
                         (scan_id,)).fetchone()
        if row:
            log_event(row["org_id"], "system", action, "scan", scan_id, detail)
    except Exception:  # noqa: BLE001 - audit must not break scan completion
        pass
from scan_engine import (run_engines_parallel, run_gitleaks,
                         run_semgrep, run_sca)  # noqa: E402
from docker_runner import run_scan_isolated, sandbox_mode  # noqa: E402
from ai_layer import analyze_finding, read_snippet  # noqa: E402
from groq_provider import make_llm_client  # noqa: E402
from sink_audit import (  # noqa: E402
    analyze_sink,
    audit_candidates,
    discover_sinks,
    enabled as sink_audit_enabled,
    should_store,
)

log = logging.getLogger("braimsec.tasks")

# Critical-error owner alerts (api/error_alerts.py): installed only in
# real worker/beat processes via Celery signals — importing this module
# (API process, tests) must not attach a root-logger alert handler.
try:
    from celery.signals import beat_init, worker_ready  # noqa: E402

    def _install_error_alerts(**_kwargs):
        from error_alerts import install_error_alert_handler  # noqa: E402
        install_error_alert_handler()

    worker_ready.connect(_install_error_alerts, weak=False)
    beat_init.connect(_install_error_alerts, weak=False)
except Exception:  # noqa: BLE001 - alerting must never block boot
    pass

BROKER_URL = os.environ.get("BRAIMSEC_BROKER_URL", "redis://127.0.0.1:6379/0")

celery_app = Celery("braimsec", broker=BROKER_URL)

# Dev-only: kombu filesystem transport (no Redis needed for local smoke tests).
# e.g. BRAIMSEC_BROKER_URL=filesystem:// with the three folders below.
_transport_options = {}
for _key in ("data_folder_in", "data_folder_out", "data_folder_processed"):
    _v = os.environ.get("BRAIMSEC_BROKER_" + _key.upper())
    if _v:
        _transport_options[_key] = _v

celery_app.conf.update(
    task_acks_late=True,            # don't lose a scan if a worker dies mid-run
    task_reject_on_worker_lost=True,
    worker_prefetch_multiplier=1,   # long tasks: fair dispatch across workers
    task_ignore_result=True,        # scan state lives in SQLite, not the backend
    task_default_queue="scans",
    broker_transport_options=_transport_options,
    timezone="UTC",                 # schedule cadences are stored UTC-aware
    # Periodic/control tasks run on a dedicated "control" queue consumed
    # by its own lightweight worker (see deploy/docker-compose.prod.yml).
    # They must NEVER share the "scans" queue: two long scans occupy both
    # scan-worker slots for up to 600s each, so heartbeat/check_schedules
    # queued behind them went stale and /api/health flapped to 503
    # (2026-12-21). Short expires drop stale periodic ticks instead of
    # flooding the queue when a worker recovers.
    beat_schedule={
        # Every minute: claim due schedules and enqueue their scans.
        # Idempotent via the DB claim in scheduler.run_scheduler_once.
        "braimsec.check-schedules": {
            "task": "braimsec.check_schedules",
            "schedule": 60.0,
            "options": {"queue": "control", "expires": 300},
        },
        # Worker liveness probe: beat enqueues it every 60s; the WORKER
        # executes it and stamps the shared DB. /api/health reads the stamp.
        "braimsec.heartbeat": {
            "task": "braimsec.heartbeat",
            "schedule": 60.0,
            "options": {"queue": "control", "expires": 120},
        },
        # Trial-lead second reminder: every 6h, nudge leads whose first
        # report email went out 3+ days ago and who never got reminded.
        "braimsec.trial-reminders": {
            "task": "braimsec.trial_reminders",
            "schedule": 6 * 3600.0,
        },
        # Daily backup restore test: unpack the newest backup tarball to a
        # temp dir and verify the DB snapshot restores cleanly (integrity
        # check + core tables queryable). Every run is recorded; the owner
        # is alerted on failure.
        # Daily: warn owners whose 7-day trial ends within 2 days
        # (lifecycle email; recorded as skipped until SMTP is configured).
        "braimsec.trial-ending": {
            "task": "braimsec.trial_ending",
            "schedule": 24 * 3600.0,
        },
        # Daily dependency re-check: OSV may disclose a vulnerability in
        # an already-scanned pin with zero code change. Alerts land in
        # the dashboard (dependency_alerts); no email is claimed.
        "braimsec.check-dependencies": {
            "task": "braimsec.check_dependencies",
            "schedule": 24 * 3600.0,
        },
        "braimsec.backup-restore-test": {
            "task": "braimsec.backup_restore_test",
            "schedule": 24 * 3600.0,
        },
    },
)

WEBHOOK_TIMEOUT_S = 10
WEBHOOK_ATTEMPTS = 3

# Soft time limits (seconds, env-tunable) for the Celery tasks.
# Deliberately NO hard `time_limit`: a hard kill looks like a lost worker,
# and with task_reject_on_worker_lost=True the message would be requeued
# forever (poison-message loop). The soft limit raises
# SoftTimeLimitExceeded *inside* the task, which we catch and record as a
# failed scan — no retry, no requeue. Individual engine subprocesses are
# additionally bounded by their own 600s timeout in scan_engine.
SCAN_SOFT_LIMIT_S = int(os.environ.get("BRAIMSEC_SCAN_SOFT_LIMIT", "1500"))
AI_REVIEW_SOFT_LIMIT_S = int(os.environ.get("BRAIMSEC_AI_REVIEW_SOFT_LIMIT",
                                            "1200"))


def queue_enabled() -> bool:
    """True when the deployment opted into the durable queue."""
    return bool(os.environ.get("BRAIMSEC_BROKER_URL"))


def _now_iso() -> str:
    from datetime import datetime, timezone
    return datetime.now(timezone.utc).isoformat()


def _finding_evidence_values(f: dict) -> tuple:
    """(end_line, snippet, snippet_start_line, risk_json, cvss_vector,
    cvss_score, fixed_version) for one engine finding, storage-safe.

    The snippet arrives masked from scanner/evidence.py; it is masked
    again here (defense in depth — storage must never hold a raw
    secret) and length-capped. Risk is stored as JSON text; anything
    malformed becomes NULL rather than breaking the scan insert.
    """
    def _int_or_none(v):
        try:
            return int(v) if v is not None else None
        except (TypeError, ValueError):
            return None
    snippet = f.get("snippet")
    snippet = mask_secrets(snippet)[:4000] \
        if isinstance(snippet, str) and snippet else None
    risk = f.get("risk")
    risk_json = None
    if isinstance(risk, dict):
        try:
            risk_json = mask_secrets(json.dumps(risk, ensure_ascii=False))
        except (TypeError, ValueError):
            risk_json = None
    elif isinstance(risk, str) and risk:
        risk_json = mask_secrets(risk)[:8000]
    cvss_score = f.get("cvss_score")
    if not isinstance(cvss_score, (int, float)) \
            or not (0 <= cvss_score <= 10):
        cvss_score = None
    return (_int_or_none(f.get("end_line")), snippet,
            _int_or_none(f.get("snippet_start_line")), risk_json,
            (str(f["cvss_vector"])[:200]
             if f.get("cvss_vector") else None),
            float(cvss_score) if cvss_score is not None else None,
            (str(f["fixed_version"])[:100]
             if f.get("fixed_version") else None))


from functools import lru_cache  # noqa: E402


@lru_cache(maxsize=1)
def _engine_versions() -> dict:
    """Best-effort engine versions for the report honesty appendix
    (proposal Part 5 §4.1). Never raises; unknown versions are honest.
    Cached per process: versions cannot change without a redeploy, and
    the two subprocess probes cost ~seconds on every scan."""
    import subprocess
    out = {}
    for key, env, default, flag in (
            ("semgrep", "SEMGREP_BIN", "semgrep", "--version"),
            ("gitleaks", "GITLEAKS_BIN", "gitleaks", "version")):
        try:
            p = subprocess.run([os.environ.get(env, default), flag],
                               capture_output=True, text=True, timeout=30)
            text = (p.stdout or p.stderr or "").strip().splitlines()
            out[key] = text[0][:80] if text else "unknown"
        except Exception:  # noqa: BLE001
            out[key] = "unknown"
    try:
        rules = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                             "..", "scanner", "rules", "braimsec-taint.yaml")
        with open(rules, "rb") as f:
            out["braimsec_taint_rules"] = \
                "braimsec-taint.yaml@" + hashlib.sha256(f.read()).hexdigest()[:8]
    except Exception:  # noqa: BLE001
        out["braimsec_taint_rules"] = "unknown"
    return out


def _deliver_webhook(scan_id: str) -> None:
    """Best-effort signed webhook on terminal scan state. Never fails the scan."""
    db = get_db()
    row = db.execute(
        "SELECT id, org_id, status, total_findings, finished_at, error,"
        " webhook_url, webhook_secret FROM scans WHERE id=?",
        (scan_id,)).fetchone()
    db.close()
    if not row or not row["webhook_url"]:
        return
    event = "scan.completed" if row["status"] == "done" else "scan.failed"
    payload = {
        "event": event,
        "scan_id": row["id"],
        "org_id": row["org_id"],
        "status": row["status"],
        "total_findings": row["total_findings"] or 0,
        "finished_at": row["finished_at"],
        "error": row["error"],
    }
    body = json.dumps(payload, separators=(",", ":")).encode()
    # Stored Fernet-encrypted (enc:v1:); legacy plaintext rows pass
    # through until the startup migration rewrites them. A value that
    # fails to decrypt (tampered / wrong master key) fails closed:
    # never send unsigned or sign with garbage.
    from secret_crypto import decrypt_at_rest
    try:
        raw_secret = decrypt_at_rest(row["webhook_secret"] or "")
    except Exception:  # noqa: BLE001
        log.error("webhook secret for scan %s cannot be decrypted; "
                  "not sending", scan_id)
        return
    if not raw_secret:
        log.error("webhook for scan %s has no signing secret; not sending",
                  scan_id)
        return
    sig = hmac.new(raw_secret.encode(), body,
                   hashlib.sha256).hexdigest()
    headers = {"Content-Type": "application/json",
               "X-BraimSec-Event": event,
               "X-BraimSec-Signature": f"sha256={sig}"}
    for attempt in range(1, WEBHOOK_ATTEMPTS + 1):
        try:
            # SSRF-guarded: pinned IP, no redirects, blocked ranges refused.
            status = safe_webhook_post(row["webhook_url"], body, headers,
                                       WEBHOOK_TIMEOUT_S)
            if 200 <= status < 300:
                return
            log.warning("webhook %s -> %s (attempt %d)",
                        row["webhook_url"], status, attempt)
        except Exception as e:  # noqa: BLE001 - best effort by design
            log.warning("webhook %s failed (attempt %d): %s",
                        row["webhook_url"], attempt, e)
        time.sleep(2 ** attempt)
    log.error("webhook %s undelivered after %d attempts (scan %s)",
              row["webhook_url"], WEBHOOK_ATTEMPTS, scan_id)


def _deliver_failure_email(scan_id: str) -> None:
    """Email the org when an on-demand scan fails terminally.

    Scheduled scans alert through evaluate_schedule_alerts and VCS scans
    through evaluate_vcs_alerts (both already include email). A plain
    API/dashboard scan previously fired only its webhook — an org that
    launched it and walked away heard nothing when it failed. Best-effort:
    never raises, never breaks scan completion.
    """
    try:
        db = get_db()
        try:
            row = db.execute(
                "SELECT org_id, status, target_name, error, vcs_repo_id"
                " FROM scans WHERE id=?", (scan_id,)).fetchone()
            if not row or row["status"] != "failed" or row["vcs_repo_id"]:
                return
            # Scheduled scans are linked from the schedule side and alert
            # through evaluate_schedule_alerts — never double-send.
            sched = db.execute(
                "SELECT 1 FROM schedules WHERE last_scan_id=?",
                (scan_id,)).fetchone()
            if sched:
                return
            from email_alerts import dispatch_email_alerts  # noqa: E402
            dispatch_email_alerts(
                db, org_id=row["org_id"], schedule_id=None, vcs_repo_id=None,
                scan_id=scan_id, event="scan.failed", severity="error",
                new_count=0,
                heading=row["target_name"] or scan_id,
                subheading=(row["error"] or "unknown error")[:200],
                findings=[])
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - best-effort by design
        log.exception("failure email dispatch crashed for %s", scan_id)


# --- Owner platform-health alerts ----------------------------------------
# Scan failures and backup restore-test failures are platform signals for
# Mahmoud (engine/docker trouble, broken backups), so they go to the owner
# org's own alert channels — the same dashboard-managed email addresses +
# Telegram chats used by the trial-lead alert. Every alert kind is
# throttled by cooldown (env-tunable) so a broken engine cannot spam him.
# All of this is best-effort: alerting must never raise, never break the
# scan, and never break the beat task.

def _alert_cooldown_s(event: str) -> int:
    """Per-event alert cooldown in seconds (read at call time for tests)."""
    if event == "scan.failed":
        return int(os.environ.get("BRAIMSEC_SCAN_FAIL_ALERT_COOLDOWN_S",
                                 "1800"))
    return int(os.environ.get("BRAIMSEC_BACKUP_RESTORE_ALERT_COOLDOWN_S",
                              "21600"))


def _owner_alert_due(db, event: str) -> bool:
    """True when no owner alert for `event` fired within its cooldown.

    Self-healing: creates the throttle table when a worker runs ahead of
    the API's init_db. Fail-open: any DB trouble means "due" — one extra
    alert beats a silently missed platform failure.
    """
    from datetime import datetime, timezone  # noqa: E402
    db.execute("CREATE TABLE IF NOT EXISTS owner_alert_throttle ("
               "event TEXT PRIMARY KEY, last_sent_at TEXT NOT NULL)")
    try:
        row = db.execute("SELECT last_sent_at FROM owner_alert_throttle"
                         " WHERE event=?", (event,)).fetchone()
    except Exception:  # noqa: BLE001 - fail-open
        return True
    if not row or not row["last_sent_at"]:
        return True
    try:
        last = datetime.fromisoformat(row["last_sent_at"])
    except ValueError:
        return True
    if last.tzinfo is None:
        last = last.replace(tzinfo=timezone.utc)
    elapsed = (datetime.now(timezone.utc) - last).total_seconds()
    return elapsed >= _alert_cooldown_s(event)


def _owner_alert_stamp(db, event: str) -> None:
    db.execute("INSERT INTO owner_alert_throttle(event, last_sent_at)"
               " VALUES(?,?)"
               " ON CONFLICT(event) DO UPDATE SET"
               " last_sent_at=excluded.last_sent_at",
               (event, _now_iso()))


def _send_owner_alert(subject: str, text: str) -> bool:
    """Dispatch subject/text to the owner org's email + Telegram channels.

    Delegates to error_alerts.send_owner_channels (enabled emails only,
    escaped HTML) so every owner alert shares one opt-out semantics.
    Returns True when at least one channel was configured. Never raises.
    """
    from error_alerts import send_owner_channels  # noqa: E402
    return send_owner_channels(subject, text)


def _alert_owner_scan_failed(scan_id: str) -> None:
    """Ping the owner's channels when a scan fails terminally.

    Throttled by cooldown; no-op for non-failed scans. Best-effort: never
    raises, never breaks scan completion.
    """
    try:
        db = get_db()
        try:
            row = db.execute(
                "SELECT id, org_id, target_name, error FROM scans"
                " WHERE id=? AND status='failed'", (scan_id,)).fetchone()
            if not row:
                return
            if not _owner_alert_due(db, "scan.failed"):
                return
            text = ("Scan failed: %s\nscan_id=%s org=%s\nerror: %s"
                    % (row["target_name"] or scan_id, row["id"],
                       row["org_id"], (row["error"] or "unknown")[:300]))
            if _send_owner_alert("BraimSec scan failed", text):
                _owner_alert_stamp(db, "scan.failed")
                db.commit()
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - owner alert must never raise
        log.exception("owner scan-failure alert failed for %s", scan_id)


# --- Backup restore test ---------------------------------------------------
# The nightly backup.sh writes tarballs to BRAIMSEC_BACKUP_DIR (host
# /root/backups/daily, bind-mounted read-only into the worker at
# /backups). A backup that cannot be restored is worthless, so beat runs
# this every 24h: unpack the newest tarball to a temp dir, verify the DB
# snapshot (integrity + core tables queryable), record the result, and
# alert the owner on failure. Never raises.

_RESTORE_REQUIRED_TABLES = ("organizations", "scans", "findings",
                            "api_keys", "subscriptions")


def _newest_backup_tarball(backup_dir: str) -> str | None:
    try:
        names = os.listdir(backup_dir)
    except OSError:
        return None
    cands = [os.path.join(backup_dir, n) for n in names
             if n.startswith("braimsec-") and n.endswith(".tar.gz")
             and os.path.isfile(os.path.join(backup_dir, n))]
    if not cands:
        return None
    return max(cands, key=os.path.getmtime)


def _extract_backup_db(tarball_path: str, dest_dir: str) -> str:
    """Extract the braimsec-backup.db member; return its extracted path."""
    import tarfile  # noqa: E402
    with tarfile.open(tarball_path, "r:gz") as tf:
        db_members = [m for m in tf.getmembers()
                      if os.path.basename(m.name) == "braimsec-backup.db"
                      and m.isfile()]
        if not db_members:
            raise RuntimeError("tarball has no braimsec-backup.db member")
        member = db_members[0]
        # filter="data" (3.12+): no absolute paths, no ".." traversal, no
        # devices/symlinks. The tarball comes from our own backup job, but
        # restores stay defensive.
        tf.extract(member, path=dest_dir, filter="data")
        extracted = os.path.join(dest_dir, member.name)
        if not os.path.isfile(extracted):
            raise RuntimeError("extracted DB missing after unpack")
        return extracted


def _verify_restored_db(db_path: str) -> str:
    """Sanity-check a restored snapshot; returns detail, raises on failure."""
    import sqlite3  # noqa: E402
    con = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    try:
        row = con.execute("PRAGMA integrity_check").fetchone()
        if not row or row[0] != "ok":
            raise RuntimeError(
                "integrity_check: %s" % (row[0] if row else "no result"))
        tables = {r[0] for r in con.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        missing = [t for t in _RESTORE_REQUIRED_TABLES if t not in tables]
        if missing:
            raise RuntimeError("missing tables: " + ",".join(missing))
        counts = {}
        for t in ("organizations", "scans"):
            counts[t] = con.execute(f"SELECT count(*) FROM {t}").fetchone()[0]
        return ("integrity ok; tables ok; organizations=%d scans=%d"
                % (counts["organizations"], counts["scans"]))
    finally:
        con.close()


def _run_backup_restore_test(backup_dir: str | None = None):
    """Verify the newest backup actually restores.

    Returns (status, detail, backup_file); status is "ok", "failed" or
    "missing". backup_dir is explicit so tests can point at fixtures
    (defaults to BRAIMSEC_BACKUP_DIR).
    """
    bdir = backup_dir or os.environ.get("BRAIMSEC_BACKUP_DIR",
                                        "/backups/daily")
    tarball = _newest_backup_tarball(bdir)
    if not tarball:
        return ("missing", "no braimsec-*.tar.gz found in %s" % bdir, "")
    tmpdir = tempfile.mkdtemp(prefix="braimsec-restore-test-")
    try:
        db_path = _extract_backup_db(tarball, tmpdir)
        detail = _verify_restored_db(db_path)
        return ("ok", "%s: %s" % (os.path.basename(tarball), detail),
                tarball)
    except Exception as e:  # noqa: BLE001 - any failure is the signal
        return ("failed", "%s: %s" % (os.path.basename(tarball), e),
                tarball)
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)


def _alert_owner_backup_restore_failed(backup_file: str, status: str,
                                       detail: str) -> None:
    """Ping the owner's channels when the restore test fails or backups vanish.

    Throttled separately from scan failures. Best-effort: never raises.
    """
    try:
        db = get_db()
        try:
            if not _owner_alert_due(db, "backup.restore_test"):
                return
            text = ("Backup restore verification %s.\nbackup: %s\ndetail: %s"
                    % (status, backup_file or "(none found)", detail[:500]))
            if _send_owner_alert("BraimSec backup restore test FAILED",
                                 text):
                _owner_alert_stamp(db, "backup.restore_test")
                db.commit()
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - owner alert must never raise
        log.exception("owner backup-restore alert failed")


@celery_app.task(name="braimsec.backup_restore_test")
def backup_restore_test():
    """Daily backup restore verification (beat). Records + alerts. Never raises."""
    try:
        status, detail, backup_file = _run_backup_restore_test()
    except Exception as e:  # noqa: BLE001 - the crash IS the signal
        log.exception("backup restore test crashed")
        status, detail, backup_file = "failed", "test crashed: %s" % e, ""
    try:
        db = get_db()
        try:
            db.execute("CREATE TABLE IF NOT EXISTS backup_restore_tests ("
                       "id INTEGER PRIMARY KEY AUTOINCREMENT,"
                       " checked_at TEXT NOT NULL,"
                       " backup_file TEXT NOT NULL DEFAULT '',"
                       " status TEXT NOT NULL DEFAULT 'unknown',"
                       " detail TEXT NOT NULL DEFAULT '')")
            db.execute("INSERT INTO backup_restore_tests"
                       " (checked_at, backup_file, status, detail)"
                       " VALUES (?,?,?,?)",
                       (_now_iso(), backup_file, status, detail[:2000]))
            db.commit()
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - recording must not break the task
        log.exception("recording backup restore test result failed")
    if status != "ok":
        _alert_owner_backup_restore_failed(backup_file, status, detail)


@celery_app.task(name="braimsec.run_scan", bind=True, max_retries=2,
                 soft_time_limit=SCAN_SOFT_LIMIT_S)
def run_scan(self, scan_id: str, target_dir: str, cleanup_dir: str | None = None,
             baseline_scan_id: str | None = None):
    """Run both engines, store normalized findings. Idempotent on retry."""
    return _run_scan_impl(self, scan_id, target_dir, cleanup_dir,
                          baseline_scan_id)


def _relpath(target_dir, p):
    """Normalize an engine-reported path to a relpath under target_dir."""
    if not p:
        return p
    ap = p if os.path.isabs(p) else os.path.join(target_dir, p)
    return os.path.relpath(ap, target_dir)


def _run_incremental(db, scan_id, org_id, target_dir, baseline_scan_id):
    """Diff-based rescan against a baseline scan's fingerprint.

    Returns (findings, incremental_of). Raises RuntimeError (→ failed scan,
    no retry) on baseline problems: the baseline must exist, be complete,
    and belong to the same org.
    """
    from incremental import (fingerprint_tree, plan_incremental,
                             merge_findings, SCANABLE_EXTS)
    brow = db.execute(
        "SELECT fingerprint_json, org_id, status FROM scans WHERE id=?",
        (baseline_scan_id,)).fetchone()
    if brow is None:
        raise RuntimeError(f"baseline scan not found: {baseline_scan_id}")
    if brow["org_id"] != org_id:
        raise RuntimeError("baseline scan belongs to another organization")
    if brow["status"] != "done":
        raise RuntimeError(
            f"baseline scan is not complete (status={brow['status']})")
    try:
        old_fp = json.loads(brow["fingerprint_json"] or "{}")
    except (json.JSONDecodeError, TypeError):
        old_fp = {}
    old_rows = db.execute(
        "SELECT tool, rule_id, severity, message, file, line, col,"
        " ai_verdict, ai_confidence, ai_explanation, ai_fix"
        " FROM findings WHERE scan_id=?", (baseline_scan_id,)).fetchall()
    # Carried findings keep their AI review: the code did not change, so the
    # verdict stands — and the AI-review quota is not re-spent on it.
    old_findings = [{**dict(r),
                     "file": _relpath(target_dir, r["file"])} for r in old_rows]

    new_fp = fingerprint_tree(target_dir)
    plan = plan_incremental(old_fp, new_fp, target_dir)
    if plan["no_change"]:
        # Fast path: nothing changed — carry every finding, run no engines.
        return old_findings, baseline_scan_id

    scope_abs = [os.path.join(target_dir, rel)
                 for rel in plan["scope_files"]
                 if os.path.isfile(os.path.join(target_dir, rel))]
    # Semgrep only scans code; gitleaks re-checks every changed file
    # (a changed manifest could theoretically gain a secret).
    code_scope = [p for p in scope_abs if p.endswith(SCANABLE_EXTS)]
    if sandbox_mode() == "docker":
        # One sandboxed run over the union scope; SCA stays on the host
        # (it needs the OSV network). run_scan_isolated returns
        # host-absolute paths, same as the local engines.
        calls = [lambda: run_scan_isolated(target_dir, scope_abs)]
    else:
        calls = [lambda: run_semgrep(target_dir, code_scope),
                 lambda: run_gitleaks(target_dir, scope_abs)]
    if plan["sca_needed"]:
        calls.append(lambda: run_sca(target_dir))
    fresh = run_engines_parallel(calls)
    # else: manifests unchanged → SCA skipped. A periodic full SCA is still
    # required to catch newly published CVEs on old packages.
    for f in fresh:
        f["file"] = _relpath(target_dir, f["file"])
    merged = merge_findings(old_findings, fresh, set(plan["scope_files"]))
    # NB: invalidation covers the whole scope (not just changed files):
    # import-hop neighbors are rescanned, so their old findings must not
    # be carried alongside the fresh ones (that would duplicate them).
    return merged, baseline_scan_id


# --- Scan failure classification (retry policy) ---------------------------
# A failed scan attempt is either DETERMINISTIC (retrying can never
# succeed — fail the scan immediately, exactly one attempt) or TRANSIENT
# (timeouts, OOM-kills, engine hiccups — keep the Celery retry policy).
#
# Conservative deterministic set: a missing/unusable target, docker
# rejecting the invocation (rc=125: invalid --cpus etc.), engine
# misconfiguration, and broken baseline references. Timeouts
# (SoftTimeLimitExceeded, engine "timed out") and OOM-killed runs
# (rc=137) stay transient: host/memory pressure varies between attempts.
_DETERMINISTIC_FAILURE_MARKERS = (
    "not a directory",  # missing/unusable target
    "rc=125",  # docker rejected the invocation (invalid --cpus etc.)
    "binary not found",  # engine misconfiguration
    "baseline scan not found",
    "belongs to another organization",
    "baseline scan is not complete",
    "sandboxed scan timed out",  # same target+budget: retry only re-burns 10m
    "timed out: ",  # engine timeout on the same target is deterministic
)


def is_deterministic_failure(exc: BaseException) -> bool:
    """True if retrying the scan after this failure can never succeed.

    Add new never-retryable error kinds here (message substrings,
    lowercased before matching). When in doubt, leave a failure
    transient: an unnecessary retry costs minutes, a wrongly-skipped
    retry costs a scan that could have succeeded.
    """
    if isinstance(exc, SoftTimeLimitExceeded):
        return False  # timeouts stay transient: host pressure varies
    msg = str(exc).lower()
    return any(m in msg for m in _DETERMINISTIC_FAILURE_MARKERS)


def _capture_dependency_snapshot(db, scan_id: str, target_dir: str):
    """Snapshot pinned dependencies for daily OSV re-checks (best-effort).

    Runs before source cleanup; stores pins only, never source code.
    Anonymous trial scans are skipped (system org, no dashboard owner).
    """
    try:
        row = db.execute(
            "SELECT s.org_id, s.project_id, s.target_name, o.name AS org_name"
            " FROM scans s LEFT JOIN organizations o ON o.id = s.org_id"
            " WHERE s.id=?", (scan_id,)).fetchone()
        if not row or not row["org_id"] or not row["target_name"]:
            return
        if (row["org_name"] or "") == "BraimSec Trial (system)":
            return
        import dependency_monitor
        dependency_monitor.capture_snapshot(
            row["org_id"], row["project_id"], row["target_name"],
            scan_id, target_dir)
    except Exception:  # noqa: BLE001 - monitoring never breaks a scan
        log.exception("dependency snapshot failed for scan %s", scan_id)


def _run_scan_impl(task_self, scan_id: str, target_dir: str,
                   cleanup_dir: str | None = None,
                   baseline_scan_id: str | None = None):
    """Task body as a plain function (testable without Celery machinery).

    baseline_scan_id: run incrementally against that scan's fingerprint
    baseline (diff-based rescan). Requires a persistent target_path —
    zip uploads are always full scans.
    """
    from incremental import fingerprint_tree
    db = get_db()
    will_retry = False
    try:
        # Terminal guard: a redelivered/duplicate task for a scan that
        # already finished (done/failed, incl. superseded queue dedup)
        # must not re-run engines or resurrect the scan.
        _row = db.execute("SELECT status FROM scans WHERE id=?",
                          (scan_id,)).fetchone()
        if _row is not None and _row["status"] in ("done", "failed"):
            return {"scan_id": scan_id, "skipped": _row["status"]}
        # Idempotency: a redelivered task must not duplicate findings.
        db.execute("DELETE FROM findings WHERE scan_id=?", (scan_id,))
        db.execute("UPDATE scans SET status='running', started_at=?,"
                   " attempt_count=COALESCE(attempt_count,0)+1 WHERE id=?",
                   (_now_iso(), scan_id))
        db.commit()
        scan_row = db.execute("SELECT org_id FROM scans WHERE id=?",
                              (scan_id,)).fetchone()
        org_id = scan_row["org_id"] if scan_row else None
        incremental_of = None
        if baseline_scan_id:
            findings, incremental_of = _run_incremental(
                db, scan_id, org_id, target_dir, baseline_scan_id)
        else:
            if sandbox_mode() == "docker":
                # semgrep+gitleaks run isolated in the sandbox container;
                # SCA stays on the host (manifest parsing + OSV lookups
                # need the network and never execute target code).
                # A ContainerError fails the scan loudly: docker mode must
                # never silently degrade to an un-isolated scan.
                findings = run_engines_parallel([
                    lambda: run_scan_isolated(target_dir),
                    lambda: run_sca(target_dir)])
            else:
                findings = run_engines_parallel([
                    lambda: run_semgrep(target_dir),
                    lambda: run_gitleaks(target_dir),
                    lambda: run_sca(target_dir)])
        for f in findings:
            db.execute(
                """INSERT INTO findings
                   (scan_id, tool, rule_id, severity, message, file, line, col,
                    ai_verdict, ai_confidence, ai_explanation, ai_fix,
                    end_line, snippet, snippet_start_line, risk,
                    cvss_vector, cvss_score, fixed_version)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (scan_id, f["tool"], f["rule_id"], f["severity"],
                 mask_secrets(f["message"]), f["file"], f["line"], f["col"],
                 f.get("ai_verdict"), f.get("ai_confidence"),
                 mask_secrets(f.get("ai_explanation")),
                 mask_secrets(f.get("ai_fix")),
                 *_finding_evidence_values(f)),
            )
        db.execute(
            "UPDATE scans SET status='done', finished_at=?, total_findings=?,"
            " fingerprint_json=?, incremental_of=?, engines_json=? WHERE id=?",
            (_now_iso(), len(findings),
             json.dumps(fingerprint_tree(target_dir)), incremental_of,
             json.dumps(_engine_versions()), scan_id),
        )
        db.commit()
        _capture_dependency_snapshot(db, scan_id, target_dir)
        _audit_scan_terminal(db, scan_id, "scan.completed",
                             {"total_findings": len(findings)})
    except Exception as e:  # noqa: BLE001 - prototype: record failure
        # Deterministic failures (bad target, docker arg errors, engine
        # misconfiguration, broken baselines) can never succeed on retry:
        # fail the scan immediately instead of burning attempts. Everything
        # else (timeouts, OOM-kills, engine hiccups) keeps the retry policy
        # with backoff, keeping the target dir alive for the next attempt.
        if (is_deterministic_failure(e)
                or task_self.request.retries >= (task_self.max_retries or 0)):
            if isinstance(e, SoftTimeLimitExceeded):
                error = (f"scan exceeded the {SCAN_SOFT_LIMIT_S}s time limit")
            else:
                error = str(e)
            db.execute(
                "UPDATE scans SET status='failed', finished_at=?, error=?"
                " WHERE id=?", (_now_iso(), error, scan_id))
            db.commit()
            _audit_scan_terminal(db, scan_id, "scan.failed",
                                 {"error": error[:200]})
        else:
            will_retry = True
            raise task_self.retry(exc=e, countdown=2 ** task_self.request.retries * 10)
    finally:
        db.close()
        if not will_retry and cleanup_dir and os.path.isdir(cleanup_dir):
            shutil.rmtree(cleanup_dir, ignore_errors=True)
    if not will_retry:
        _deliver_webhook(scan_id)
        _deliver_failure_email(scan_id)
        # Platform-health signal for the owner: scan failures usually mean
        # engine/docker trouble. Throttled + best-effort (see helper).
        _alert_owner_scan_failed(scan_id)
        # Scheduled scans: diff vs the previous scheduled run and fire the
        # new-findings alert webhook. Best-effort: alerting must never break
        # scan completion.
        try:
            from scheduler import evaluate_schedule_alerts  # noqa: E402
            evaluate_schedule_alerts(scan_id)
        except Exception:  # noqa: BLE001
            log.exception("schedule alert evaluation failed for scan %s",
                          scan_id)
        # VCS (push-triggered) scans: same treatment vs the previous push scan.
        try:
            from vcs import evaluate_vcs_alerts  # noqa: E402
            evaluate_vcs_alerts(scan_id)
        except Exception:  # noqa: BLE001
            log.exception("vcs alert evaluation failed for scan %s",
                          scan_id)
        # GitHub PR comments: post/update the scan summary on the PR thread
        # when the scan was PR-triggered (no-op otherwise). Best-effort.
        try:
            from github_pr import maybe_post_pr_comment  # noqa: E402
            maybe_post_pr_comment(scan_id)
        except Exception:  # noqa: BLE001
            log.exception("pr comment posting failed for scan %s",
                          scan_id)
        # GitLab MR notes: same contract (no-op for non-MR scans).
        try:
            from gitlab_mr import maybe_post_mr_comment  # noqa: E402
            maybe_post_mr_comment(scan_id)
        except Exception:  # noqa: BLE001
            log.exception("mr comment posting failed for scan %s",
                          scan_id)
        # Automatic security certificate: issued only when the scan
        # completed with no critical/high findings (certificates.py
        # enforces eligibility + idempotency). Best-effort: a
        # certificate failure must never break scan completion.
        try:
            from certificates import issue_for_scan  # noqa: E402
            cert = issue_for_scan(scan_id)
            if cert:
                log.info("certificate %s issued for scan %s",
                         cert["cert_number"], scan_id)
        except Exception:  # noqa: BLE001
            log.exception("certificate issuance failed for scan %s",
                          scan_id)


@celery_app.task(name="braimsec.check_dependencies")
def check_dependencies():
    """Daily OSV re-check of captured dependency pins.

    New vulnerabilities disclosed after the original scan become
    dashboard alerts (dependency_alerts) + audit records + one grouped
    message per org on its configured alert channels. Fail-soft:
    OSV/network errors create nothing and snapshots stay due.
    """
    import dependency_monitor
    result = dependency_monitor.check_all_due(max_age_hours=24)
    for alert in result.get("new_alerts", []):
        try:
            from audit import log_event
            log_event(alert["org_id"], "system", "dependency.alert_created",
                      "dependency_alert", str(alert["id"]),
                      {"package": alert.get("name"),
                       "version": alert.get("version"),
                       "vuln_id": alert.get("vuln_id"),
                       "severity": alert.get("severity"),
                       "fixed_version": alert.get("fixed_version")}, "")
        except Exception:  # noqa: BLE001 - alert row is the record
            log.exception("dependency alert audit failed")
    # Fan new alerts out to each org's channels (email/Telegram/...),
    # grouped + deduped by notified_at inside the dispatcher.
    dispatch = dependency_monitor.dispatch_alert_notifications()
    log.info("dependency check: due=%s checked=%s failed=%s new=%s "
             "notified=%s pending_no_channel=%s",
             result.get("due"), result.get("checked"),
             result.get("failed"), len(result.get("new_alerts", [])),
             dispatch.get("notified"),
             dispatch.get("pending_no_channel"))
    return {"due": result.get("due"), "checked": result.get("checked"),
            "failed": result.get("failed"),
            "new_alerts": len(result.get("new_alerts", [])),
            "notified": dispatch.get("notified"),
            "pending_no_channel": dispatch.get("pending_no_channel")}


@celery_app.task(name="braimsec.run_ai_review", bind=True, max_retries=2,
                 soft_time_limit=AI_REVIEW_SOFT_LIMIT_S)
def run_ai_review(self, scan_id: str):
    """LLM second-opinion review of every finding.

    Each reviewed finding consumes one unit of the org's monthly AI-review
    quota (the real variable cost) and is recorded in the usage ledger.
    """
    return _run_ai_review_impl(self, scan_id)


def _run_ai_review_impl(task_self, scan_id: str):
    """Task body as a plain function (testable without Celery machinery)."""
    client = make_llm_client()
    db = get_db()
    will_retry = False
    sink_summary = {"status": "skipped", "sites": 0, "candidates": 0,
                    "audited": 0, "confirmed": 0, "skipped_quota": 0}
    try:
        scan = db.execute("SELECT org_id, target_dir FROM scans WHERE id=?",
                          (scan_id,)).fetchone()
        org_id = scan["org_id"] if scan else None
        target_dir = scan["target_dir"] if scan else None
        rows = db.execute("SELECT * FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
        # Only pending findings: retries resume where the last attempt stopped
        # and never double-bill the AI-review quota.
        pending = [r for r in rows if r["ai_verdict"] is None]
        failed = 0
        for r in pending:
            f = dict(r)
            snippet = read_snippet(f.get("file") or "", f.get("line") or 0)
            t0 = time.monotonic()
            try:
                res = analyze_finding(client, f, snippet)
            except Exception as e:  # noqa: BLE001 - one bad finding != dead job
                log.warning("ai review failed for finding %s: %s", f["id"], e)
                failed += 1
                continue
            wall_ms = int((time.monotonic() - t0) * 1000)
            db.execute(
                """UPDATE findings SET ai_verdict=?, ai_confidence=?,
                   ai_explanation=?, ai_fix=? WHERE id=?""",
                (res["ai_verdict"], res["ai_confidence"],
                 mask_secrets(res["ai_explanation"]),
                 mask_secrets(res["ai_fix"]), f["id"]),
            )
            db.commit()
            if org_id:
                record_usage(org_id, "ai_review", scan_id, wall_time_ms=wall_ms)
        if pending and failed == len(pending):
            # Total outage (e.g. LLM down): retry the whole batch with backoff.
            raise RuntimeError("all findings failed AI review")
        # --- High-risk sink auditing: proactive second pass over dangerous
        # sinks (SSRF, command injection, ...) that no scanner rule fired on.
        # Each AI call spends one ai_review quota unit — the same pool as
        # finding reviews. Findings created here are pre-reviewed, so the
        # pending-findings loop above (ai_verdict IS NULL) never re-bills them.
        if sink_audit_enabled() and client.configured:
            if not (target_dir and os.path.isdir(target_dir)):
                # Sources gone (e.g. cleaned-up zip upload): nothing to hunt.
                sink_summary["status"] = "skipped_no_sources"
            else:
                try:
                    sites = discover_sinks(target_dir)
                except Exception as e:  # noqa: BLE001 - fail-soft
                    log.warning("sink discovery failed for scan %s: %s",
                                scan_id, e)
                    sites = []
                candidates = audit_candidates(sites)
                sink_summary.update(status="audited", sites=len(sites),
                                    candidates=len(candidates))
                new_findings = 0
                for idx, site in enumerate(candidates):
                    if org_id:
                        allowed, _, _ = quota_check(org_id, "ai_review", 1)
                        if not allowed:
                            # Quota exhausted mid-pass: count the rest as skipped.
                            sink_summary["skipped_quota"] = len(candidates) - idx
                            break
                    snippet = read_snippet(site["file"], site["line"], radius=30)
                    t0 = time.monotonic()
                    try:
                        res = analyze_sink(client, site, snippet)
                    except Exception as e:  # noqa: BLE001 - one bad site != dead job
                        log.warning("sink audit failed at %s:%s: %s",
                                    site["file"], site["line"], e)
                        continue
                    wall_ms = int((time.monotonic() - t0) * 1000)
                    sink_summary["audited"] += 1
                    if org_id:
                        record_usage(org_id, "ai_review", scan_id,
                                     wall_time_ms=wall_ms)
                    if not should_store(res):
                        continue
                    # Idempotency: a retried job must not duplicate sink findings.
                    dup = db.execute(
                        "SELECT 1 FROM findings WHERE scan_id=? AND tool='sink-audit'"
                        " AND rule_id=? AND file=? AND line=?",
                        (scan_id, site["category"] + "-sink",
                         site["file"], site["line"])).fetchone()
                    if dup:
                        continue
                    db.execute(
                        """INSERT INTO findings
                           (scan_id, tool, rule_id, severity, message, file, line, col,
                            ai_verdict, ai_confidence, ai_explanation, ai_fix)
                           VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
                        (scan_id, "sink-audit", site["category"] + "-sink",
                         site["severity"],
                         mask_secrets(res["ai_explanation"]), site["file"],
                         site["line"], site["col"], res["ai_verdict"],
                         res["ai_confidence"],
                         mask_secrets(res["ai_explanation"]),
                         mask_secrets(res["ai_fix"])),
                    )
                    db.commit()
                    new_findings += 1
                if new_findings:
                    db.execute("UPDATE scans SET total_findings = total_findings + ?"
                               " WHERE id=?", (new_findings, scan_id))
                    db.commit()
                sink_summary["confirmed"] = new_findings
        elif not sink_audit_enabled():
            sink_summary["status"] = "disabled"
        else:
            sink_summary["status"] = "skipped_no_llm"
    except Exception as e:  # noqa: BLE001
        if isinstance(e, RuntimeError) and task_self.request.retries < (task_self.max_retries or 0):
            will_retry = True
            raise task_self.retry(exc=e, countdown=2 ** task_self.request.retries * 30)
        log.error("ai review job %s failed: %s", scan_id, e)
    finally:
        db.close()
    return {"scan_id": scan_id, "will_retry": will_retry,
            "sink_audit": sink_summary}


def enqueue_scan(scan_id: str, target_dir: str, cleanup_dir: str | None,
                 background_tasks=None, baseline_scan_id: str | None = None) -> str:
    """Route a scan to the durable queue, or inline when unconfigured.

    Returns "celery" or "inline" so callers (and tests) can observe routing.
    """
    if queue_enabled():
        run_scan.delay(scan_id, target_dir, cleanup_dir, baseline_scan_id)
        return "celery"
    if background_tasks is not None:
        background_tasks.add_task(run_scan, scan_id, target_dir, cleanup_dir,
                                  baseline_scan_id)
    else:
        run_scan(scan_id, target_dir, cleanup_dir, baseline_scan_id)
    return "inline"


def enqueue_ai_review(scan_id: str, background_tasks=None) -> str:
    """Route an AI review to the durable queue, or inline when unconfigured."""
    if queue_enabled():
        run_ai_review.delay(scan_id)
        return "celery"
    if background_tasks is not None:
        background_tasks.add_task(run_ai_review, scan_id)
    else:
        run_ai_review(scan_id)
    return "inline"


@celery_app.task(name="braimsec.check_schedules")
def check_schedules():
    """Celery beat (every 60s): run due scheduled scans and reports.

    Idempotent: ``scheduler.run_scheduler_once`` and
    ``scheduled_reports.run_report_scheduler_once`` claim each due
    schedule with a conditional UPDATE, so overlapping beat instances
    never double-run. In dev without a broker, call it directly instead.
    """
    from scheduler import run_scheduler_once  # noqa: E402
    from scheduled_reports import run_report_scheduler_once  # noqa: E402
    from cert_monitor import run_cert_checks_once  # noqa: E402
    from uptime_monitor import run_uptime_checks_once  # noqa: E402
    from uptime_digest import run_digests_once  # noqa: E402
    return {"scans": run_scheduler_once(),
            "reports": run_report_scheduler_once(),
            "certs": run_cert_checks_once(),
            "uptime": run_uptime_checks_once(),
            "digests": run_digests_once()}


@celery_app.task(name="braimsec.heartbeat")
def heartbeat():
    """Worker liveness stamp (beat: every 60s).

    The task does nothing but stamp the shared DB with the current time.
    Because Celery executes it ON A WORKER, a fresh stamp proves a worker
    is alive and consuming tasks from the broker. /api/health reports
    worker=ok when the stamp is < 3 minutes old, stale when older, and
    unknown when no stamp exists yet (e.g. right after deploy).
    Never raises: a failed stamp must not poison the beat loop.
    """
    import socket
    try:
        db = get_db()
        try:
            db.execute(
                "INSERT INTO worker_heartbeat (id, last_beat_at, worker_host)"
                " VALUES (1, ?, ?)"
                " ON CONFLICT(id) DO UPDATE SET"
                " last_beat_at=excluded.last_beat_at,"
                " worker_host=excluded.worker_host",
                (_now_iso(), socket.gethostname()))
            db.commit()
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - heartbeat must never raise
        log.exception("heartbeat stamp failed")
    return "ok"


def _trial_reminder_email(repo_url, lang="en"):
    """Second-nudge email content (subject, text, html), bilingual."""
    if lang == "ar":
        repo = f" لـ {repo_url}" if repo_url else ""
        subject = "ما زلت تفكّر بفحص BraimSec؟"
        text = (
            "مرحباً،\n\nقبل ثلاثة أيام أجريت فحصاً أمنياً تجريبياً"
            f"{repo} مع BraimSec.\n\n"
            "النتائج ما زالت بانتظارك — ومع حساب مجاني تحصل على اقتراحات "
            "إصلاح بالذكاء الاصطناعي لكل نتيجة، بالإضافة إلى تقرير PDF "
            "يمكنك تسليمه لفريقك.\n\n"
            "ابدأ تجربتك المجانية لمدة 7 أيام (بلا بطاقة): "
            "https://braimsec.world\n\n— فريق BraimSec\n")
        html = (
            '<p dir="rtl">مرحباً،</p><p dir="rtl">قبل ثلاثة أيام أجريت '
            f"فحصاً أمنياً تجريبياً{repo} مع BraimSec.</p>"
            '<p dir="rtl">النتائج ما زالت بانتظارك — ومع حساب مجاني تحصل '
            "على اقتراحات إصلاح بالذكاء الاصطناعي لكل نتيجة، بالإضافة إلى "
            "تقرير PDF يمكنك تسليمه لفريقك.</p>"
            '<p dir="rtl"><a href="https://braimsec.world">ابدأ تجربتك '
            "المجانية لمدة 7 أيام</a> (بلا بطاقة).</p>"
            '<p dir="rtl">— فريق BraimSec</p>')
    else:
        repo = f" of {repo_url}" if repo_url else ""
        subject = "Still thinking about your BraimSec scan?"
        text = (
            "Hi,\n\nThree days ago you ran a trial security scan"
            f"{repo} with BraimSec.\n\n"
            "The findings are still waiting — and with a free "
            "account you get AI fix suggestions for each one plus "
            "a PDF report you can hand to your team.\n\n"
            "Start your 7-day free trial (no card needed): "
            "https://braimsec.world\n\n— The BraimSec team\n")
        html = (
            "<p>Hi,</p><p>Three days ago you ran a trial security "
            f"scan{repo} with BraimSec.</p>"
            "<p>The findings are still waiting — and with a free "
            "account you get AI fix suggestions for each one plus "
            "a PDF report you can hand to your team.</p>"
            '<p><a href="https://braimsec.world">Start your 7-day '
            "free trial</a> (no card needed).</p>"
            "<p>— The BraimSec team</p>")
    return subject, text, html


@celery_app.task(name="braimsec.trial_reminders")
def trial_reminders():
    """Second nudge for trial leads (beat: every 6h).

    Leads whose first report email was delivered 3+ days ago and who never
    got a reminder receive one gentle follow-up pointing at the free
    account. Idempotent via the reminded_at stamp. Never raises.
    """
    from datetime import datetime, timedelta, timezone
    from email_alerts import send_email
    sent = 0
    try:
        db = get_db()
        try:
            cutoff = (datetime.now(timezone.utc)
                      - timedelta(days=3)).isoformat()
            rows = db.execute(
                "SELECT l.email, l.lang, t.repo_url FROM trial_leads l"
                " LEFT JOIN trial_scans t ON t.scan_id=l.scan_id"
                " WHERE l.emailed_at IS NOT NULL AND l.reminded_at IS NULL"
                " AND l.emailed_at < ?", (cutoff,)).fetchall()
            for r in rows:
                lang = "ar" if (r["lang"] or "en") == "ar" else "en"
                subject, text, html = _trial_reminder_email(
                    r["repo_url"], lang)
                ok, _, _ = send_email(r["email"], subject, text, html)
                if ok:
                    db.execute(
                        "UPDATE trial_leads SET reminded_at=? WHERE email=?",
                        (_now_iso(), r["email"]))
                    sent += 1
            db.commit()
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - reminders must never raise
        log.exception("trial reminders failed")
    return {"reminded": sent}


def enqueue_vcs_ingest(repo_id: str, sha: str,
                       background_tasks=None,
                       pr_number: int | None = None,
                       clone_url: str | None = None,
                       head_ref: str | None = None) -> str:
    """Route a VCS push ingest to the durable queue, or inline when unconfigured.

    PR-triggered ingests carry ``pr_number`` plus the PR head's ``clone_url``
    (possibly a fork) and ``head_ref`` branch.

    Returns "celery" or "inline" so callers (and tests) can observe routing.
    """
    if queue_enabled():
        vcs_ingest.delay(repo_id, sha, pr_number=pr_number,
                         clone_url=clone_url, head_ref=head_ref)
        return "celery"
    if background_tasks is not None:
        background_tasks.add_task(_vcs_ingest_inline, repo_id, sha,
                                  pr_number=pr_number, clone_url=clone_url,
                                  head_ref=head_ref)
    else:
        _vcs_ingest_inline(repo_id, sha, pr_number=pr_number,
                           clone_url=clone_url, head_ref=head_ref)
    return "inline"


def _vcs_ingest_inline(repo_id: str, sha: str, pr_number: int | None = None,
                       clone_url: str | None = None,
                       head_ref: str | None = None):
    from vcs import _ingest_vcs_push  # noqa: E402
    return _ingest_vcs_push(repo_id, sha, pr_number=pr_number,
                            clone_url=clone_url, head_ref=head_ref)


@celery_app.task(name="braimsec.vcs_ingest", bind=True, max_retries=0,
                 soft_time_limit=600)
def vcs_ingest(self, repo_id: str, sha: str, pr_number: int | None = None,
               clone_url: str | None = None, head_ref: str | None = None):
    """Celery task: clone a pushed commit and create a scan for it.

    PR-triggered runs additionally record the scan in ``pr_scans`` so the
    terminal hook can post/update the PR comment (see ``github_pr``).
    """
    from vcs import _ingest_vcs_push  # noqa: E402
    return _ingest_vcs_push(repo_id, sha, pr_number=pr_number,
                            clone_url=clone_url, head_ref=head_ref)


@celery_app.task(name="braimsec.trial_ending")
def trial_ending():
    """Daily trial-ending lifecycle email (beat). Never raises."""
    try:
        from lifecycle_emails import notify_trials_ending
        return notify_trials_ending(within_days=2)
    except Exception:  # noqa: BLE001
        return {"candidates": 0, "sent": 0, "skipped": 0}
