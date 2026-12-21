"""Monthly KPI dashboard numbers (api/kpi.py).

Honest-by-construction definitions (Mahmoud, 2026-12-21): visits alone
are not success. Every rate is None (shown as "not enough data") when
its denominator is zero — never an invented marketing percentage.

- visitors: distinct anonymous visitor ids with a pageview in the month
  (first-party analytics; the public beacon can receive fake events, so
  this is an indicator, not accounting).
- signups: organizations created in the month, owner org and the
  system trial org excluded. Manual/test orgs cannot be distinguished
  from self-serve signups in the current schema, so the count is
  labelled as-is.
- funnel: visitors -> trial scans started -> trial scans completed ->
  signups -> paid customers (new paid in month). Scan counts come from
  the trial_scans/scans ledgers (server-side truth), not from beacon
  events a visitor can fake or block. Every step rate is None
  ("not enough data") when its denominator is zero. Steps are monthly
  totals, not a per-visitor cohort: a signup this month may come from
  last month's scan, so a rate can exceed 100% at tiny volumes — it is
  shown as computed, never clamped or invented.
- paid: distinct orgs with a *paid invoice* (invoices are minted only
  for confirmed payments — never for trials). Conversion is cumulative
  paid orgs / cumulative signups up to the month end.
- retention: of the orgs whose paid period covered the previous month,
  how many also cover this month. Insufficient data until a previous
  month has at least one paid customer.
- accuracy: read live from benchmark/results.json (reference corpus),
  never hardcoded; missing file -> insufficient data.
- scan duration: finished scans in the month, finished_at-started_at.
- operating cost: server + amortised domain + estimated AI usage.
  An estimate, labelled as such; per-paid-customer is None while
  there are zero paid customers.

Months are calendar months in Asia/Beirut.
"""
import json
import os
import statistics
from datetime import datetime, timezone
from zoneinfo import ZoneInfo

from database import get_db

LOCAL_TZ = ZoneInfo("Asia/Beirut")
OWNER_ORG_ID = "owner"
# System org that owns anonymous trial scans (api/main.py TRIAL_ORG_NAME);
# it is not a signup and must never inflate the funnel.
TRIAL_ORG_NAME = "BraimSec Trial (system)"

# Initial goals, set after measuring the 2026-12 baseline (no external
# customer yet). Editable from the dashboard; stored in kpi_goals.
DEFAULT_GOALS = {
    "signup_rate": 0.05,          # 5% of visitors start
    "conversion_rate": 0.10,      # 10% of signups ever pay
    "retention_rate": 0.80,       # 80% of paid continue next month
    "recall": 0.90,               # benchmark detection
    "false_positive_rate": 0.20,  # benchmark FP ceiling (lower is better)
    "median_scan_seconds": 120,   # median scan duration ceiling
    "cost_per_paid_usd": 3.0,     # well under the $10 Starter price
}
GOAL_KEYS = tuple(DEFAULT_GOALS)


def _month_bounds(month: str):
    """(start_utc, end_utc) datetimes for a 'YYYY-MM' Beirut month."""
    year, mon = (int(p) for p in month.split("-"))
    start = datetime(year, mon, 1, tzinfo=LOCAL_TZ)
    end = (datetime(year + 1, 1, 1, tzinfo=LOCAL_TZ) if mon == 12
           else datetime(year, mon + 1, 1, tzinfo=LOCAL_TZ))
    return (start.astimezone(timezone.utc), end.astimezone(timezone.utc))


def _shift_month(month: str, delta: int) -> str:
    year, mon = (int(p) for p in month.split("-"))
    idx = year * 12 + (mon - 1) + delta
    return f"{idx // 12:04d}-{idx % 12 + 1:02d}"


def _rate(num, den):
    return None if not den else num / den


def _table_exists(db, name):
    return db.execute(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name=?",
        (name,)).fetchone() is not None


def _paid_orgs_covering(db, start_iso, end_iso):
    """Orgs whose paid invoice period covers [start, end) of a month.

    Falls back to the issue month when period dates are absent.
    """
    if not _table_exists(db, "invoices"):
        return set()
    rows = db.execute(
        "SELECT org_id, issued_at, period_start, period_end FROM invoices"
        " WHERE status='paid'").fetchall()
    orgs = set()
    for r in rows:
        ps, pe = r["period_start"], r["period_end"]
        if ps and pe:
            if ps < end_iso and pe >= start_iso:
                orgs.add(r["org_id"])
        elif start_iso <= r["issued_at"] < end_iso:
            orgs.add(r["org_id"])
    return orgs


def _benchmark():
    path = os.environ.get("BRAIMSEC_BENCHMARK_RESULTS") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "benchmark",
        "results.json")
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        groups = data["braimsec"]["groups"]
        # Newer results carry an aggregate "all" group; summing every
        # group would double-count it.
        selected = [groups["all"]] if "all" in groups \
            else list(groups.values())
        tp = sum(g["tp"] for g in selected)
        fp = sum(g["fp"] for g in selected)
        tn = sum(g["tn"] for g in selected)
        fn = sum(g["fn"] for g in selected)
    except (OSError, ValueError, KeyError, TypeError):
        return {"available": False}
    total = tp + fp + tn + fn
    return {
        "available": True,
        "date": data.get("date"),
        "samples": data.get("corpus", {}).get("samples", total),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
        "recall": _rate(tp, tp + fn),
        "precision": _rate(tp, tp + fp),
        "false_positive_rate": _rate(fp, fp + tn),
        "accuracy": _rate(tp + tn, total),
    }


def ensure_goals_table(db):
    db.execute(
        "CREATE TABLE IF NOT EXISTS kpi_goals ("
        " key TEXT PRIMARY KEY, value REAL NOT NULL, updated_at TEXT)")


def get_goals(db=None):
    own = db is None
    db = db or get_db()
    try:
        ensure_goals_table(db)
        stored = {r["key"]: r["value"] for r in
                  db.execute("SELECT key, value FROM kpi_goals")}
        return {k: stored.get(k, v) for k, v in DEFAULT_GOALS.items()}
    finally:
        if own:
            db.close()


def set_goals(values: dict) -> dict:
    """Validate + persist goal edits; unknown keys are rejected."""
    unknown = set(values) - set(GOAL_KEYS)
    if unknown:
        raise ValueError(f"unknown goal(s): {sorted(unknown)}")
    clean = {}
    for key, val in values.items():
        if not isinstance(val, (int, float)) or isinstance(val, bool) \
                or val < 0:
            raise ValueError(f"{key}: non-negative number required")
        if key.endswith("_rate") or key in ("recall",
                                            "false_positive_rate"):
            if val > 1:
                raise ValueError(f"{key}: fraction between 0 and 1")
        clean[key] = float(val)
    now = datetime.now(timezone.utc).isoformat()
    db = get_db()
    try:
        ensure_goals_table(db)
        for key, val in clean.items():
            db.execute(
                "INSERT INTO kpi_goals (key, value, updated_at)"
                " VALUES (?,?,?) ON CONFLICT(key) DO UPDATE SET"
                " value=excluded.value, updated_at=excluded.updated_at",
                (key, val, now))
        db.commit()
        return get_goals(db)
    finally:
        db.close()


def _month_kpis(db, month):
    start, end = _month_bounds(month)
    s, e = start.isoformat(), end.isoformat()
    visitors = db.execute(
        "SELECT COUNT(DISTINCT visitor_id) AS c FROM analytics_events"
        " WHERE event='pageview' AND created_at>=? AND created_at<?",
        (s, e)).fetchone()["c"]
    signups = db.execute(
        "SELECT COUNT(*) AS c FROM organizations"
        " WHERE id!=? AND name!=? AND created_at>=? AND created_at<?",
        (OWNER_ORG_ID, TRIAL_ORG_NAME, s, e)).fetchone()["c"]
    cum_signups = db.execute(
        "SELECT COUNT(*) AS c FROM organizations"
        " WHERE id!=? AND name!=? AND created_at<?",
        (OWNER_ORG_ID, TRIAL_ORG_NAME, e)).fetchone()["c"]
    paid_covering = _paid_orgs_covering(db, s, e)
    if _table_exists(db, "invoices"):
        paid_ever = {r["org_id"] for r in db.execute(
            "SELECT DISTINCT org_id FROM invoices"
            " WHERE status='paid' AND issued_at<?", (e,))}
        new_paid = {r["org_id"] for r in db.execute(
            "SELECT DISTINCT org_id FROM invoices WHERE status='paid'"
            " AND issued_at>=? AND issued_at<?", (s, e))}
        revenue_cents = db.execute(
            "SELECT COALESCE(SUM(amount_cents),0) AS c FROM invoices"
            " WHERE status='paid' AND issued_at>=? AND issued_at<?",
            (s, e)).fetchone()["c"]
    else:
        paid_ever, new_paid, revenue_cents = set(), set(), 0
    trials = db.execute(
        "SELECT COUNT(*) AS c FROM subscriptions WHERE status='trialing'"
        " AND created_at<?", (e,)).fetchone()["c"] \
        if _table_exists(db, "subscriptions") else 0

    prev = _shift_month(month, -1)
    ps, pe = (d.isoformat() for d in _month_bounds(prev))
    prev_paid = _paid_orgs_covering(db, ps, pe)
    retained = len(prev_paid & paid_covering)

    durations = []
    for r in db.execute(
            "SELECT started_at, finished_at FROM scans"
            " WHERE status IN ('done','completed') AND finished_at>=?"
            " AND finished_at<? AND started_at IS NOT NULL", (s, e)):
        try:
            secs = (datetime.fromisoformat(r["finished_at"])
                    - datetime.fromisoformat(r["started_at"])
                    ).total_seconds()
        except ValueError:
            continue
        if secs >= 0:
            durations.append(secs)
    scans_done = db.execute(
        "SELECT COUNT(*) AS c FROM scans WHERE finished_at>=?"
        " AND finished_at<?", (s, e)).fetchone()["c"]
    scans_started = db.execute(
        "SELECT COUNT(*) AS c FROM scans WHERE created_at>=?"
        " AND created_at<?", (s, e)).fetchone()["c"]
    scans_completed = db.execute(
        "SELECT COUNT(*) AS c FROM scans WHERE status='done'"
        " AND finished_at>=? AND finished_at<?", (s, e)).fetchone()["c"]
    if _table_exists(db, "trial_scans"):
        trial_started = db.execute(
            "SELECT COUNT(*) AS c FROM trial_scans WHERE created_at>=?"
            " AND created_at<?", (s, e)).fetchone()["c"]
        trial_completed = db.execute(
            "SELECT COUNT(*) AS c FROM trial_scans t"
            " JOIN scans sc ON sc.id=t.scan_id"
            " WHERE sc.status='done' AND sc.finished_at>=?"
            " AND sc.finished_at<?", (s, e)).fetchone()["c"]
    else:
        trial_started = trial_completed = 0

    server = float(os.environ.get("KPI_SERVER_MONTHLY_USD", "6"))
    domain = float(os.environ.get("KPI_DOMAIN_MONTHLY_USD", "1.25"))
    ai_tokens = 0
    if _table_exists(db, "usage_ledger"):
        ai_tokens = db.execute(
            "SELECT COALESCE(SUM(tokens_used),0) AS c FROM usage_ledger"
            " WHERE kind='ai_review' AND created_at>=? AND created_at<?",
            (s, e)).fetchone()["c"]
    ai_rate = float(os.environ.get("KPI_AI_USD_PER_1M_TOKENS", "0.55"))
    ai_cost = ai_tokens / 1_000_000 * ai_rate
    total_cost = server + domain + ai_cost

    return {
        "month": month,
        "visitors": visitors,
        "signups": signups,
        "signup_rate": _rate(signups, visitors),
        "cumulative_signups": cum_signups,
        "new_paid_customers": len(new_paid),
        "paid_customers": len(paid_covering),
        "cumulative_paid_customers": len(paid_ever),
        "conversion_rate": _rate(len(paid_ever), cum_signups),
        "trialing_subscriptions": trials,
        "revenue_usd": revenue_cents / 100,
        "retention": {
            "previous_paid": len(prev_paid),
            "retained": retained,
            "rate": _rate(retained, len(prev_paid)),
            "sufficient_data": len(prev_paid) > 0,
        },
        "scans_finished": scans_done,
        "scans_started": scans_started,
        "scans_completed": scans_completed,
        "trial_scans_started": trial_started,
        "trial_scans_completed": trial_completed,
        "funnel": {
            "visitors": visitors,
            "scan_started": trial_started,
            "scan_completed": trial_completed,
            "signups": signups,
            "paid": len(new_paid),
            "rates": {
                "visitor_to_scan": _rate(trial_started, visitors),
                "scan_completion": _rate(trial_completed, trial_started),
                "scan_to_signup": _rate(signups, trial_completed),
                "signup_to_paid": _rate(len(new_paid), signups),
            },
            "sufficient_data": visitors > 0,
        },
        "scan_duration_seconds": {
            "count": len(durations),
            "average": (statistics.fmean(durations)
                        if durations else None),
            "median": (statistics.median(durations)
                       if durations else None),
        },
        "operating_cost": {
            "estimate": True,
            "server_usd": server,
            "domain_amortised_usd": domain,
            "ai_estimate_usd": round(ai_cost, 4),
            "ai_tokens": ai_tokens,
            "total_usd": round(total_cost, 2),
            "per_paid_customer_usd": (
                round(total_cost / len(paid_covering), 2)
                if paid_covering else None),
            "per_scan_usd": (round(total_cost / scans_done, 4)
                             if scans_done else None),
        },
    }


def monthly_kpis(month: str | None = None,
                 now: datetime | None = None) -> dict:
    now = (now or datetime.now(timezone.utc)).astimezone(LOCAL_TZ)
    month = month or now.strftime("%Y-%m")
    # Validate format early (raises ValueError on garbage).
    _month_bounds(month)
    db = get_db()
    try:
        current = _month_kpis(db, month)
        history = [_month_kpis(db, _shift_month(month, -i))
                   for i in range(5, -1, -1)]
        return {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "month": month,
            "current": current,
            "history": history,
            "accuracy": _benchmark(),
            "goals": get_goals(db),
            "goals_are_initial": True,
            "definitions": {
                "signup_rate": "signups / visitors (pageview visitors)",
                "conversion_rate":
                    "cumulative paid orgs / cumulative signups",
                "retention":
                    "paid last month and still paid this month /"
                    " paid last month",
                "paid": "paid invoice only; trials never count",
                "funnel": "visitors -> trial scans started -> trial "
                          "scans completed -> signups -> new paid; "
                          "monthly totals (not a cohort), rates None "
                          "when the denominator is zero",
                "cost": "estimate: server + domain amortised + AI usage",
            },
        }
    finally:
        db.close()
