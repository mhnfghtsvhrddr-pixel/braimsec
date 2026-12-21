"""SQLite storage for BraimSec API (prototype)."""
import os
import sqlite3

DB_PATH = os.environ.get(
    "BRAIMSEC_DB",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "braimsec.db"),
)

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    target_name TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'queued',
    created_at TEXT NOT NULL,
    started_at TEXT,
    finished_at TEXT,
    total_findings INTEGER DEFAULT 0,
    error TEXT
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id),
    tool TEXT NOT NULL,
    rule_id TEXT NOT NULL,
    severity TEXT NOT NULL,
    message TEXT,
    file TEXT,
    line INTEGER,
    col INTEGER,
    end_line INTEGER,
    snippet TEXT,
    snippet_start_line INTEGER,
    risk TEXT,
    cvss_vector TEXT,
    cvss_score REAL,
    fixed_version TEXT
);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
-- Subscription foundation: orgs, per-customer API keys, monthly quotas.
CREATE TABLE IF NOT EXISTS organizations (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    plan TEXT NOT NULL DEFAULT 'free',
    status TEXT NOT NULL DEFAULT 'active',
    created_at TEXT NOT NULL,
    period TEXT NOT NULL DEFAULT '',
    scans_used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS api_keys (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    key_hash TEXT NOT NULL UNIQUE,
    key_prefix TEXT NOT NULL,
    name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL DEFAULT 'member',
    created_at TEXT NOT NULL,
    last_used_at TEXT,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_api_keys_hash ON api_keys(key_hash);
CREATE INDEX IF NOT EXISTS idx_api_keys_org ON api_keys(org_id);
-- Phase 2 (enterprise): projects group scans and scope API keys within an org.
CREATE TABLE IF NOT EXISTS projects (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_projects_org ON projects(org_id);
-- Phase 1 (subscriptions): plans catalog, subscription lifecycle, usage ledger.
CREATE TABLE IF NOT EXISTS plans (
    plan_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    monthly_price_cents INTEGER NOT NULL DEFAULT 0,
    scan_quota INTEGER NOT NULL,
    ai_review_quota INTEGER NOT NULL,
    max_projects INTEGER NOT NULL DEFAULT 1,
    max_seats INTEGER NOT NULL DEFAULT 1,
    features TEXT NOT NULL DEFAULT '[]',
    rate_limit_tier TEXT NOT NULL DEFAULT 'standard'
);
CREATE TABLE IF NOT EXISTS subscriptions (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL UNIQUE REFERENCES organizations(id),
    plan_id TEXT NOT NULL REFERENCES plans(plan_id),
    status TEXT NOT NULL DEFAULT 'active',
    current_period_start TEXT NOT NULL,
    current_period_end TEXT NOT NULL,
    trial_ends_at TEXT,
    canceled_at TEXT,
    payment_provider TEXT,
    external_subscription_id TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS usage_ledger (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    scan_id TEXT,
    kind TEXT NOT NULL,
    tokens_used INTEGER NOT NULL DEFAULT 0,
    wall_time_ms INTEGER NOT NULL DEFAULT 0,
    period TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_usage_org_period ON usage_ledger(org_id, period, kind);
-- Phase 2 (enterprise): immutable audit trail. Who did what, when, from
-- where. Append-only by convention: no UPDATE/DELETE statements exist for
-- this table anywhere in the codebase. actor is an API key prefix or
-- 'owner'/'system' — the full secret never enters the log.
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    actor TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL,
    resource_type TEXT NOT NULL DEFAULT '',
    resource_id TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '{}',
    ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_org_time ON audit_log(org_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_org_action ON audit_log(org_id, action);
CREATE TABLE IF NOT EXISTS audit_archives (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL DEFAULT '',
    cutoff TEXT NOT NULL,
    row_count INTEGER NOT NULL,
    sha256 TEXT NOT NULL,
    filename TEXT NOT NULL,
    first_id INTEGER,
    last_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_archives_org ON audit_archives(org_id, created_at DESC);
-- Scheduled scans + new-findings alerts (webhooks + email). A schedule re-scans a server-local target_path on a
-- daily/weekly cadence; each run incrementalizes against the previous
-- scheduled scan. last_error surfaces the latest driver failure in the UI.
CREATE TABLE IF NOT EXISTS schedules (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    target_path TEXT NOT NULL,
    frequency TEXT NOT NULL DEFAULT 'daily',
    run_time TEXT NOT NULL DEFAULT '02:00',
    weekday INTEGER,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    alert_severity TEXT NOT NULL DEFAULT 'warning',
    webhook_url TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT NOT NULL,
    last_scan_id TEXT,
    prev_scan_id TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_schedules_due ON schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_schedules_org ON schedules(org_id);
-- Scheduled executive reports: weekly/monthly manager PDFs emailed to the
-- org's alert_emails recipients. Separate from scan schedules (no target,
-- no webhook): the report is built from stored scan data, no rescan.
CREATE TABLE IF NOT EXISTS report_schedules (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    name TEXT NOT NULL,
    frequency TEXT NOT NULL DEFAULT 'weekly',
    run_time TEXT NOT NULL DEFAULT '08:00',
    weekday INTEGER,
    day_of_month INTEGER,
    timezone TEXT NOT NULL DEFAULT 'UTC',
    project_id TEXT,
    days INTEGER NOT NULL DEFAULT 90,
    enabled INTEGER NOT NULL DEFAULT 1,
    last_run_at TEXT,
    next_run_at TEXT NOT NULL,
    last_error TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_report_schedules_due
    ON report_schedules(enabled, next_run_at);
CREATE INDEX IF NOT EXISTS idx_report_schedules_org
    ON report_schedules(org_id);
-- Alert delivery log: one row per fired (or attempted) notification.
CREATE TABLE IF NOT EXISTS vcs_repos (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    project_id TEXT,
    provider TEXT NOT NULL,          -- github | gitlab
    repo_url TEXT NOT NULL,          -- normalized https://host/owner/repo
    full_name TEXT NOT NULL,         -- owner/repo (or gitlab group path)
    branch TEXT NOT NULL DEFAULT 'main',
    webhook_secret_hash TEXT NOT NULL,
    webhook_secret_enc TEXT,         -- encrypted raw secret (github HMAC only)
    github_token_enc TEXT,           -- encrypted GitHub PAT for PR comments
    gitlab_token_enc TEXT,           -- encrypted GitLab token for MR comments
    connection_id TEXT,              -- vcs_connections.id when OAuth-linked
    provider_repo_id TEXT,           -- provider numeric id (as text)
    webhook_id TEXT,                 -- provider webhook/hook id when auto-installed
    webhook_url TEXT NOT NULL DEFAULT '',
    alert_severity TEXT NOT NULL DEFAULT 'warning',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_scan_id TEXT,
    prev_scan_id TEXT,
    last_scan_at TEXT,
    last_error TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vcs_repos_org ON vcs_repos(org_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_vcs_repos_org_url
    ON vcs_repos(org_id, repo_url);
-- PR scan tracking: one row per PR-triggered scan, so the scan terminal
-- hook can post/update a comment on the right PR thread.
CREATE TABLE IF NOT EXISTS pr_scans (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id),
    repo_id TEXT NOT NULL REFERENCES vcs_repos(id),
    pr_number INTEGER NOT NULL,
    head_sha TEXT NOT NULL,
    comment_id INTEGER,              -- GitHub issue-comment id (NULL until posted)
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pr_scans_repo ON pr_scans(repo_id, pr_number);
-- OAuth account connections (GitHub/GitLab): token Fernet-encrypted,
-- never returned by the API. One connection per org+provider+account.
CREATE TABLE IF NOT EXISTS vcs_connections (
    id TEXT PRIMARY KEY,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    provider TEXT NOT NULL,          -- github | gitlab
    provider_user_id TEXT NOT NULL,
    login TEXT NOT NULL DEFAULT '',
    token_enc TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    UNIQUE(org_id, provider, provider_user_id)
);
CREATE INDEX IF NOT EXISTS idx_vcs_connections_org
    ON vcs_connections(org_id, provider);
-- One-time OAuth CSRF states (SHA-256 hash only, short TTL).
CREATE TABLE IF NOT EXISTS vcs_oauth_states (
    state_hash TEXT PRIMARY KEY,
    org_id TEXT NOT NULL,
    provider TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS notifications (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    schedule_id TEXT REFERENCES schedules(id),
    vcs_repo_id TEXT REFERENCES vcs_repos(id),
    scan_id TEXT NOT NULL,
    event TEXT NOT NULL DEFAULT 'schedule.alert',
    severity TEXT NOT NULL,
    new_count INTEGER NOT NULL DEFAULT 0,
    webhook_url TEXT NOT NULL DEFAULT '',
    channel TEXT NOT NULL DEFAULT 'webhook',
    recipient TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'pending',
    attempts INTEGER NOT NULL DEFAULT 0,
    response_code INTEGER,
    error TEXT,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
);
-- Email alert recipients: per-org addresses for new-findings alerts.
-- The list itself is the switch: no enabled rows => no email alerts.
-- (channel='email' rows in notifications carry the address in recipient.)
CREATE TABLE IF NOT EXISTS alert_emails (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    email TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_alert_emails_org_email
    ON alert_emails(org_id, email);
CREATE TABLE IF NOT EXISTS trial_scans (
    scan_id TEXT PRIMARY KEY REFERENCES scans(id),
    ip TEXT NOT NULL,
    repo_url TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trial_scans_created
    ON trial_scans(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_trial_scans_ip
    ON trial_scans(ip, created_at DESC);
-- Trial lead capture: emails left on the /trial page CTA after a scan
-- completes ("send me the full report"). No account, no spam — one row
-- per email; sales follow-up reads this table.
CREATE TABLE IF NOT EXISTS trial_leads (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    scan_id TEXT REFERENCES trial_scans(scan_id),
    ip TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    emailed_at TEXT,
    reminded_at TEXT,
    lang TEXT NOT NULL DEFAULT 'en',
    UNIQUE(email, scan_id)
);
CREATE INDEX IF NOT EXISTS idx_trial_leads_created
    ON trial_leads(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_alert_emails_org ON alert_emails(org_id);
-- Telegram alert chats: per-org chat ids for new-findings alerts.
-- The list itself is the switch: no rows => no telegram alerts.
-- (channel='telegram' rows in notifications carry the chat id in recipient.)
CREATE TABLE IF NOT EXISTS telegram_chats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    chat_id TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_telegram_chats_org_chat
    ON telegram_chats(org_id, chat_id);
CREATE INDEX IF NOT EXISTS idx_telegram_chats_org ON telegram_chats(org_id);
CREATE TABLE IF NOT EXISTS slack_webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    webhook_url_enc TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_slack_webhooks_org_hash
    ON slack_webhooks(org_id, url_hash);
CREATE INDEX IF NOT EXISTS idx_slack_webhooks_org ON slack_webhooks(org_id);
CREATE TABLE IF NOT EXISTS teams_webhooks (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    webhook_url_enc TEXT NOT NULL,
    url_hash TEXT NOT NULL,
    label TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_teams_webhooks_org_hash
    ON teams_webhooks(org_id, url_hash);
CREATE INDEX IF NOT EXISTS idx_teams_webhooks_org ON teams_webhooks(org_id);
-- TLS certificate expiry monitoring: per-org hostnames probed by the beat
-- worker (~daily). last_status: never|ok|expiring|error. last_alerted_at
-- drives the anti-spam repeat window (see cert_monitor.py).
CREATE TABLE IF NOT EXISTS cert_domains (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    warn_days INTEGER NOT NULL DEFAULT 14,
    webhook_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    last_checked_at TEXT,
    last_expires_at TEXT,
    last_days_left INTEGER,
    last_status TEXT NOT NULL DEFAULT 'never',
    last_error TEXT,
    last_alerted_at TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_cert_domains_org_host
    ON cert_domains(org_id, hostname, port);
CREATE INDEX IF NOT EXISTS idx_cert_domains_org ON cert_domains(org_id);
-- HTTP(S) uptime monitoring: per-org URL targets probed by the beat worker
-- (each at most every check_interval_s). last_status: never|up|down|error.
-- consecutive_failures gates the down alert (anti-flap); last_alert_event
-- tracks which alert fired last ('uptime.down' -> a recovery alert is due).
CREATE TABLE IF NOT EXISTS uptime_targets (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 443,
    path TEXT NOT NULL DEFAULT '/',
    use_https INTEGER NOT NULL DEFAULT 1,
    expected_status INTEGER,
    keyword TEXT NOT NULL DEFAULT '',
    check_interval_s INTEGER NOT NULL DEFAULT 300,
    webhook_url TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    latency_warn_ms INTEGER,
    last_slow_alerted_at TEXT,
    last_slow_alert_event TEXT,
    last_checked_at TEXT,
    last_status TEXT NOT NULL DEFAULT 'never',
    last_http_code INTEGER,
    last_latency_ms INTEGER,
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    last_alerted_at TEXT,
    last_alert_event TEXT,
    created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_uptime_targets_org_host
    ON uptime_targets(org_id, hostname, port, path);
CREATE INDEX IF NOT EXISTS idx_uptime_targets_org ON uptime_targets(org_id);
-- Public status pages: one org may publish several pages (per product),
-- each under a globally unique slug. Public endpoints expose only enabled
-- pages and their org's targets / public incidents.
CREATE TABLE IF NOT EXISTS status_pages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    title TEXT NOT NULL,
    slug TEXT NOT NULL UNIQUE,
    headline TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_status_pages_org ON status_pages(org_id);
-- Incident log. Incidents are opened automatically by uptime.down alerts
-- (one open incident per target) and resolved automatically by
-- uptime.recovered; orgs can also manage them manually.
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    title TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'investigating',
    impact TEXT NOT NULL DEFAULT 'minor',
    target_id INTEGER,
    public_visible INTEGER NOT NULL DEFAULT 1,
    started_at TEXT NOT NULL,
    resolved_at TEXT,
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incidents_org ON incidents(org_id, started_at DESC);
CREATE INDEX IF NOT EXISTS idx_incidents_target_open
    ON incidents(target_id, status);
CREATE TABLE IF NOT EXISTS incident_updates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    status TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_incident_updates_inc
    ON incident_updates(incident_id, created_at);
-- Daily uptime aggregates: one row per target per UTC day, feeding the
-- 90-day uptime bars on status pages. Pruned after 120 days.
CREATE TABLE IF NOT EXISTS uptime_daily (
    target_id INTEGER NOT NULL REFERENCES uptime_targets(id),
    day TEXT NOT NULL,
    checks_up INTEGER NOT NULL DEFAULT 0,
    checks_down INTEGER NOT NULL DEFAULT 0,
    checks_error INTEGER NOT NULL DEFAULT 0,
    latency_sum_ms INTEGER NOT NULL DEFAULT 0,
    latency_n INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (target_id, day)
);
-- Scheduled maintenance windows. While a window is active, uptime.down
-- alerts for covered targets are suppressed (logged, not sent) and no
-- incident auto-opens. Empty target_ids_json = covers all targets.
CREATE TABLE IF NOT EXISTS maintenance_windows (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    target_ids_json TEXT NOT NULL DEFAULT '[]',
    starts_at TEXT NOT NULL,
    ends_at TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'scheduled',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_maintenance_org
    ON maintenance_windows(org_id, starts_at);
-- Per-org uptime digest configuration (weekly/monthly email summary of
-- uptime %, latency, incidents and expiring certs). One row per org.
CREATE TABLE IF NOT EXISTS uptime_digests (
    org_id TEXT PRIMARY KEY REFERENCES organizations(id),
    enabled INTEGER NOT NULL DEFAULT 1,
    frequency TEXT NOT NULL DEFAULT 'weekly',
    day_of_week INTEGER NOT NULL DEFAULT 0,
    day_of_month INTEGER NOT NULL DEFAULT 1,
    hour INTEGER NOT NULL DEFAULT 8,
    last_sent_at TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
-- Per-org HMAC signing secrets for outgoing alert webhooks. The secret is
-- generated server-side, Fernet-encrypted at rest, and shown to the org
-- owner exactly once at rotation time (never returned by the API again).
CREATE TABLE IF NOT EXISTS webhook_signing_secrets (
    org_id TEXT PRIMARY KEY REFERENCES organizations(id),
    secret_enc TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_notifications_sched ON notifications(schedule_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_notifications_org ON notifications(org_id, created_at DESC);
-- idx_notifications_vcs is created post-migration in init_db(): the column
-- does not exist on pre-VCS databases when this script first runs.
-- Team finding triage: one row per finding with its workflow status,
-- assignee (an api_keys.id of the same org) and a note. Change history
-- is append-only in triage_history.
CREATE TABLE IF NOT EXISTS finding_triage (
    finding_id INTEGER PRIMARY KEY REFERENCES findings(id),
    status TEXT NOT NULL DEFAULT 'open',
    assigned_to TEXT,
    note TEXT NOT NULL DEFAULT '',
    updated_by TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_triage_status ON finding_triage(status);
CREATE INDEX IF NOT EXISTS idx_triage_assignee ON finding_triage(assigned_to);
CREATE TABLE IF NOT EXISTS triage_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id),
    org_id TEXT NOT NULL REFERENCES organizations(id),
    changed_by TEXT NOT NULL DEFAULT '',
    changed_at TEXT NOT NULL,
    from_status TEXT NOT NULL DEFAULT '',
    to_status TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_triage_hist ON triage_history(finding_id, changed_at DESC);
-- False-positive suppressions: per-org fingerprints (tool|rule_id|file|message,
-- same scheme as scheduler.finding_fingerprint) triaged as false_positive.
-- The scheduler's new-findings diff skips these, so a triaged false
-- positive never re-alerts on later scheduled runs. Leaving
-- false_positive (any other status) deletes the suppression row.
CREATE TABLE IF NOT EXISTS finding_suppressions (
    org_id TEXT NOT NULL REFERENCES organizations(id),
    fingerprint TEXT NOT NULL,
    reason TEXT NOT NULL DEFAULT '',
    created_by TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    PRIMARY KEY (org_id, fingerprint)
);
-- Worker liveness heartbeat: a single row stamped by the braimsec.heartbeat
-- Celery task (beat, every 60s). Because the task EXECUTES on a worker, a
-- fresh stamp proves a worker is alive and consuming from the broker.
-- /api/health reports worker=ok/stale/unknown from this row.
CREATE TABLE IF NOT EXISTS worker_heartbeat (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_beat_at TEXT NOT NULL,
    worker_host TEXT NOT NULL DEFAULT ''
);
-- Owner alert throttle: one row per event kind, so platform-health alerts
-- (scan failures, backup restore-test failures) do not spam the owner when
-- failures cluster. last_sent_at is a UTC ISO timestamp.
CREATE TABLE IF NOT EXISTS owner_alert_throttle (
    event TEXT PRIMARY KEY,
    last_sent_at TEXT NOT NULL
);
-- Backup restore-test history: every periodic verification run records its
-- result here (ops trail; alert on failure goes through owner_alert_throttle).
CREATE TABLE IF NOT EXISTS backup_restore_tests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    checked_at TEXT NOT NULL,
    backup_file TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'unknown',
    detail TEXT NOT NULL DEFAULT ''
);
-- Automatic security-scan certificates (api/certificates.py). Issued when
-- a scan completes with no critical/high findings, or manually by an
-- owner/admin attestation for website/API scopes. cert_number is the
-- public verification key (BS-YYYY-MMDD-NNN); scan_id links the issuing
-- scan when there is one (NULL for manual website/API certificates).
-- status: valid | revoked (expiry is computed from expires_at).
CREATE TABLE IF NOT EXISTS certificates (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    cert_number TEXT NOT NULL UNIQUE,
    org_id TEXT,
    org_name TEXT NOT NULL DEFAULT '',
    owner_name TEXT NOT NULL DEFAULT '',
    scope_type TEXT NOT NULL DEFAULT 'source_code',
    scope_target TEXT NOT NULL DEFAULT '',
    scan_id TEXT REFERENCES scans(id),
    scan_date TEXT NOT NULL,
    issued_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    engine_version TEXT NOT NULL DEFAULT '',
    findings_json TEXT NOT NULL DEFAULT '{}',
    status TEXT NOT NULL DEFAULT 'valid',
    revoked_at TEXT,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_certificates_org ON certificates(org_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_certificates_scan ON certificates(scan_id);
-- First-party website analytics (api/analytics.py). Privacy-light by
-- design: no IP, no user agent, no input contents — only a random
-- browser-held visitor id, the page path, the referrer domain, and a
-- coarse mobile/desktop class.
CREATE TABLE IF NOT EXISTS analytics_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    event TEXT NOT NULL,
    path TEXT NOT NULL,
    referrer_domain TEXT NOT NULL DEFAULT '',
    visitor_id TEXT NOT NULL,
    device TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_analytics_time
    ON analytics_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_analytics_event_time
    ON analytics_events(event, created_at DESC);
-- Dashboard-only password login (api/analytics.py). Only a salted
-- scrypt hash of the password, SHA-256 hashes of one-time setup
-- tokens, and SHA-256 hashes of short-lived session tokens are
-- stored — never plaintext secrets.
CREATE TABLE IF NOT EXISTS analytics_auth (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS analytics_setup_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS analytics_sessions (
    token_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
-- Main-dashboard password login (api/dashboard_auth.py), separate from
-- the analytics password above. Same storage rules: salted scrypt
-- password hash, SHA-256 hashes of one-time setup tokens (30 min)
-- and of read-only session tokens (8 h) — never plaintext secrets.
CREATE TABLE IF NOT EXISTS dashboard_auth (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    password_hash TEXT NOT NULL,
    updated_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dashboard_setup_tokens (
    token_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    used_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS dashboard_sessions (
    token_hash TEXT PRIMARY KEY,
    expires_at TEXT NOT NULL,
    created_at TEXT NOT NULL
);
"""


# Concurrency: the API server and Celery workers are separate processes
# writing to the same SQLite file. Rollback-journal mode serializes every
# writer and blocks readers during writes — under load that surfaces as
# "database is locked" 500s. WAL mode lets readers proceed during writes
# and a generous busy timeout lets writers queue instead of failing fast.
# synchronous stays FULL (the default): with WAL this is crash-safe and
# still far cheaper than rollback-journal FULL, and the audit trail must
# never lose a committed record to a power cut.
WAL_BUSY_TIMEOUT_MS = 30000


def get_db():
    conn = sqlite3.connect(DB_PATH, timeout=WAL_BUSY_TIMEOUT_MS / 1000)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute(f"PRAGMA busy_timeout={WAL_BUSY_TIMEOUT_MS}")
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript(SCHEMA)
    conn.commit()
    # Lightweight migration: AI review columns on findings
    cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)")}
    for col, ctype in (("ai_verdict", "TEXT"), ("ai_confidence", "REAL"),
                       ("ai_explanation", "TEXT"), ("ai_fix", "TEXT")):
        if col not in cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {ctype}")
    # Lightweight migration: org ownership on scans (multi-tenancy)
    scan_cols = {r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
    if "org_id" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN org_id TEXT")
        conn.execute("UPDATE scans SET org_id='owner' WHERE org_id IS NULL")
    # Lightweight migration: scan-completion webhooks (async queue)
    if "webhook_url" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN webhook_url TEXT")
    if "webhook_secret" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN webhook_secret TEXT")
    # Lightweight migration: scan target dir (high-risk sink auditing needs
    # the sources at AI-review time; may be gone for cleaned-up zip uploads)
    if "target_dir" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN target_dir TEXT")
    # Lightweight migration: finding evidence/risk fields emitted by
    # the engines (scanner/evidence.py masked snippet, scanner/risk.py
    # JSON, SCA CVSS/fixed_version). All nullable: rows from older
    # scans simply have none, consumers report absence honestly.
    for col, ctype in (("end_line", "INTEGER"), ("snippet", "TEXT"),
                       ("snippet_start_line", "INTEGER"),
                       ("risk", "TEXT"), ("cvss_vector", "TEXT"),
                       ("cvss_score", "REAL"), ("fixed_version", "TEXT")):
        if col not in cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {ctype}")
    # Lightweight migration: AI fix suggestions (cached per finding)
    finding_cols = {r["name"] for r in conn.execute("PRAGMA table_info(findings)")}
    for col, ctype in (("fix_diff", "TEXT"), ("fix_explanation", "TEXT"),
                       ("fix_confidence", "REAL"), ("fix_caveats", "TEXT"),
                       ("fix_checks", "TEXT"), ("fix_generated_at", "TEXT")):
        if col not in finding_cols:
            conn.execute(f"ALTER TABLE findings ADD COLUMN {col} {ctype}")
    # Lightweight migration: incremental scanning (diff-based rescans).
    # fingerprint_json: {relpath: sha256} of the scannable tree, captured
    # after every scan. incremental_of: id of the baseline scan when this
    # scan ran incrementally (NULL = full scan).
    if "fingerprint_json" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN fingerprint_json TEXT")
    if "incremental_of" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN incremental_of TEXT")
    # Lightweight migration: engine versions for the report honesty
    # appendix (proposal Part 5 §4.1). JSON: {semgrep, gitleaks,
    # braimsec_taint_rules}. NULL on scans that predate this logging.
    if "engines_json" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN engines_json TEXT")
    # Lightweight migration: emailed_at on trial_leads (auto follow-up
    # email added after the table first shipped).
    lead_cols = {r["name"]
                 for r in conn.execute("PRAGMA table_info(trial_leads)")}
    if "emailed_at" not in lead_cols:
        conn.execute("ALTER TABLE trial_leads ADD COLUMN emailed_at TEXT")
    if "reminded_at" not in lead_cols:
        conn.execute("ALTER TABLE trial_leads ADD COLUMN reminded_at TEXT")
    if "lang" not in lead_cols:
        conn.execute("ALTER TABLE trial_leads ADD COLUMN lang TEXT"
                     " NOT NULL DEFAULT 'en'")
    # Lightweight migration: latency-degradation alerts on uptime targets.
    uptime_cols = {r["name"]
                   for r in conn.execute("PRAGMA table_info(uptime_targets)")}
    for col, ctype in (("latency_warn_ms", "INTEGER"),
                       ("last_slow_alerted_at", "TEXT"),
                       ("last_slow_alert_event", "TEXT")):
        if col not in uptime_cols:
            conn.execute(f"ALTER TABLE uptime_targets ADD COLUMN {col} {ctype}")
    # Lightweight migration: RBAC roles on API keys (enterprise).    # viewer < member < admin < owner. Existing keys keep full historical
    # behavior as 'member' (scan + AI, no key management — which had no
    # HTTP surface before this migration anyway).
    key_cols = {r["name"] for r in conn.execute("PRAGMA table_info(api_keys)")}
    if "role" not in key_cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN role TEXT NOT NULL DEFAULT 'member'")
        conn.execute("UPDATE api_keys SET role='member' WHERE role IS NULL")
    # Lightweight migration: projects (enterprise). scans.project_id and
    # api_keys.project_id are NULL for org-wide (unscoped) rows.
    if "project_id" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN project_id TEXT")
    if "project_id" not in key_cols:
        conn.execute("ALTER TABLE api_keys ADD COLUMN project_id TEXT")
    # Lightweight migration: VCS integration (scan on push). scans.vcs_repo_id
    # links a scan to its repo; commit_sha records the exact commit scanned.
    if "vcs_repo_id" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN vcs_repo_id TEXT")
    if "commit_sha" not in scan_cols:
        conn.execute("ALTER TABLE scans ADD COLUMN commit_sha TEXT")
    # Lightweight migration: scan attempt counting (retry-policy
    # visibility). Incremented each time a scan attempt starts; a scan
    # that failed on a deterministic error shows attempt_count=1.
    if "attempt_count" not in scan_cols:
        conn.execute(
            "ALTER TABLE scans ADD COLUMN attempt_count INTEGER "
            "NOT NULL DEFAULT 0")
    # Migration: notifications gains vcs_repo_id and a nullable schedule_id
    # (VCS alerts have no schedule). SQLite cannot ALTER a column's NOT NULL,
    # so the table is rebuilt when the new column is absent.
    notif_cols = {r["name"] for r in conn.execute("PRAGMA table_info(notifications)")}
    if "vcs_repo_id" not in notif_cols:
        conn.execute("""
            CREATE TABLE notifications_new (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id TEXT NOT NULL REFERENCES organizations(id),
                schedule_id TEXT REFERENCES schedules(id),
                vcs_repo_id TEXT REFERENCES vcs_repos(id),
                scan_id TEXT NOT NULL,
                event TEXT NOT NULL DEFAULT 'schedule.alert',
                severity TEXT NOT NULL,
                new_count INTEGER NOT NULL DEFAULT 0,
                webhook_url TEXT NOT NULL DEFAULT '',
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                response_code INTEGER,
                error TEXT,
                payload TEXT NOT NULL DEFAULT '{}',
                created_at TEXT NOT NULL
            )
        """)
        conn.execute("""
            INSERT INTO notifications_new (id, org_id, schedule_id, scan_id,
                event, severity, new_count, webhook_url, status, attempts,
                response_code, error, payload, created_at)
            SELECT id, org_id, schedule_id, scan_id, event, severity,
                new_count, webhook_url, status, attempts, response_code,
                error, payload, created_at FROM notifications
        """)
        conn.execute("DROP TABLE notifications")
        conn.execute("ALTER TABLE notifications_new RENAME TO notifications")
        conn.execute("CREATE INDEX idx_notifications_sched"
                     " ON notifications(schedule_id, created_at DESC)")
        conn.execute("CREATE INDEX idx_notifications_org"
                     " ON notifications(org_id, created_at DESC)")
        conn.execute("CREATE INDEX idx_notifications_vcs"
                     " ON notifications(vcs_repo_id, created_at DESC)")
    # Post-migration index (kept out of the SCHEMA script: the vcs_repo_id
    # column does not exist yet on pre-VCS databases when it runs).
    conn.execute("CREATE INDEX IF NOT EXISTS idx_notifications_vcs"
                 " ON notifications(vcs_repo_id, created_at DESC)")
    # Migration: email alerts. notifications gains channel ('webhook' or
    # 'email') and recipient (the address for email rows). Plain ADD COLUMN
    # with defaults backfills old rows, so no table rebuild is needed.
    # alert_emails itself is covered by CREATE TABLE IF NOT EXISTS in the
    # SCHEMA script (runs on every init_db).
    notif_cols2 = {r["name"]
                   for r in conn.execute("PRAGMA table_info(notifications)")}
    if "channel" not in notif_cols2:
        conn.execute("ALTER TABLE notifications ADD COLUMN"
                     " channel TEXT NOT NULL DEFAULT 'webhook'")
    if "recipient" not in notif_cols2:
        conn.execute("ALTER TABLE notifications ADD COLUMN"
                     " recipient TEXT NOT NULL DEFAULT ''")
    # Migration: scheduled executive reports. report_schedules itself is
    # covered by CREATE TABLE IF NOT EXISTS in the SCHEMA script (runs on
    # every init_db); notifications gains a nullable report_schedule_id so
    # report deliveries are attributable (channel='email_report').
    notif_cols3 = {r["name"]
                   for r in conn.execute("PRAGMA table_info(notifications)")}
    if "report_schedule_id" not in notif_cols3:
        conn.execute("ALTER TABLE notifications"
                     " ADD COLUMN report_schedule_id TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_notifications_rsch"
                 " ON notifications(report_schedule_id, created_at DESC)")
    # Migration: GitHub PR scan comments. vcs_repos gains an encrypted GitHub
    # PAT (github_token_enc, write-only at the API layer); pr_scans is
    # covered by CREATE TABLE IF NOT EXISTS in the SCHEMA script above.
    vcs_cols = {r["name"]
                for r in conn.execute("PRAGMA table_info(vcs_repos)")}
    if "github_token_enc" not in vcs_cols:
        conn.execute("ALTER TABLE vcs_repos ADD COLUMN github_token_enc TEXT")
    # Migration: continuous GitHub/GitLab linking (2026-12-20). OAuth
    # connections + auto-installed webhooks + GitLab MR comments.
    # vcs_connections / vcs_oauth_states are covered by CREATE TABLE
    # IF NOT EXISTS in the SCHEMA script above.
    for _col in ("gitlab_token_enc", "connection_id",
                 "provider_repo_id", "webhook_id"):
        if _col not in vcs_cols:
            conn.execute(
                f"ALTER TABLE vcs_repos ADD COLUMN {_col} TEXT")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_pr_scans_repo"
                 " ON pr_scans(repo_id, pr_number)")
    # Migration: scan completion-webhook signing secrets were stored
    # plaintext in scans.webhook_secret; encrypt them at rest
    # (enc:v1: Fernet, same scheme as the *_enc columns). Idempotent:
    # already-encrypted rows are skipped by the prefix check. Without
    # BRAIMSEC_API_KEY encryption is impossible — leave rows as-is
    # (delivery still handles legacy plaintext) rather than break
    # startup; they migrate on the first boot that has the key.
    try:
        from secret_crypto import ENC_PREFIX, encrypt_at_rest
        legacy = conn.execute(
            "SELECT id, webhook_secret FROM scans"
            " WHERE webhook_secret IS NOT NULL AND webhook_secret != ''"
            " AND webhook_secret NOT LIKE ?",
            (ENC_PREFIX + "%",)).fetchall()
        for row in legacy:
            conn.execute(
                "UPDATE scans SET webhook_secret=? WHERE id=?",
                (encrypt_at_rest(row["webhook_secret"]), row["id"]))
    except Exception:  # noqa: BLE001 - never block startup on migration
        import logging
        logging.getLogger(__name__).warning(
            "webhook secret encryption migration skipped", exc_info=True)
    conn.commit()
    conn.close()
