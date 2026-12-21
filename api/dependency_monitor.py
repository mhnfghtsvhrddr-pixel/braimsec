"""Continuous dependency-vulnerability monitoring (per org/project/target).

A normal scan only reports vulnerabilities known *at scan time*. This
module closes the gap: after a scan, :func:`capture_snapshot` stores the
target's pinned dependencies (ecosystem/name/version + manifest file/line
only — never source code), and :func:`check_all_due` periodically
re-queries OSV for those pins so a vulnerability disclosed *after* the
scan, with zero code change, still surfaces as an alert.

Alerts live in ``dependency_alerts`` for the dashboard
(:func:`list_monitoring` / :func:`acknowledge_alert`) and are also
fanned out to the org's configured alert channels (email via the
existing Brevo/SMTP setup, Telegram, Slack, Teams) by
:func:`dispatch_alert_notifications`: one grouped message per org per
sweep, only for alerts never notified before (``notified_at``), so a
re-check can never re-spam the same vulnerability. Deliveries are
recorded in ``notifications`` with ``scan_id='dependency:<snapshot>'``
(NOT NULL there; same convention as cert/uptime monitors).

Identity / de-duplication rules:

* One snapshot per (org, project, target_name). Re-capturing replaces its
  pins in place (the snapshot row — and therefore alert history pointing
  at it — survives). If the pin set is unchanged, ``last_checked_at`` is
  kept so a rescan does not trigger a redundant OSV re-check; if pins
  changed, the snapshot becomes due immediately.
* One alert per (org, project, target_name, ecosystem, name, version,
  vuln_id). Re-checks only refresh ``last_seen_at`` (and severity /
  summary / fixed_version); an acknowledged alert is never resurrected
  as "new". Upgrading a pin to a new version that is also vulnerable
  creates a separate alert for the new version.

Fail-soft: any OSV/network failure creates no alerts, deletes nothing,
records ``last_error`` and leaves ``last_checked_at`` untouched so the
snapshot stays due and is retried on the next sweep. Note that
``scanner/sca.query_osv`` swallows network errors and returns ``{}``
(indistinguishable from "clean"), so the default query path here
re-implements the batch call on top of sca's client primitives and
raises instead; detail fetching reuses ``sca.fetch_vuln_details`` and a
partial result is treated as an error for the missing ids.

Tables are created by :func:`ensure_tables` (called by every public
entry point) so this module works before/without a ``database.py``
schema change; the parent integration may also call it from ``init_db``.
"""

import logging
import os
import re
import sys
import time
from datetime import datetime, timedelta, timezone

log = logging.getLogger("braimsec.dependency_monitor")

# ---------------------------------------------------------------------------
# scanner/sca import (robust to cwd / import style)
# ---------------------------------------------------------------------------

def _load_sca():
    """Import scanner/sca.py whether or not ../scanner is on sys.path.

    main.py/tasks.py already insert ../scanner, but a beat task or test
    importing this module standalone must not depend on that. A foreign
    ``sca`` module already in sys.modules is only trusted if it really
    looks like ours.
    """
    mod = sys.modules.get("sca")
    if mod is not None and hasattr(mod, "discover_manifests") \
            and hasattr(mod, "query_osv"):
        return mod
    scanner_dir = os.path.normpath(os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "scanner"))
    if scanner_dir not in sys.path:
        sys.path.insert(0, scanner_dir)
    if mod is not None:
        del sys.modules["sca"]  # wrong module shadowing ours
    import sca  # noqa: E402
    return sca


sca = _load_sca()

# Manifest filename -> parser, from sca's own registry (private but same
# repo; falling back to the public ECOSYSTEMS map keeps us working if the
# registry is renamed).
_PARSERS = getattr(sca, "_PARSERS", None) or {
    "PyPI": sca.parse_requirements,
    "npm": sca.parse_package_lock,
    "Go": sca.parse_go_mod,
    "crates.io": sca.parse_cargo_lock,
    "RubyGems": sca.parse_gemfile_lock,
}

# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

SCHEMA = """
CREATE TABLE IF NOT EXISTS dependency_snapshots (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    project_id TEXT REFERENCES projects(id),
    target_name TEXT NOT NULL,
    scan_id TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    last_checked_at TEXT,
    last_attempt_at TEXT,
    last_error TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dep_snapshots_identity
    ON dependency_snapshots(org_id, COALESCE(project_id, ''), target_name);
CREATE INDEX IF NOT EXISTS idx_dep_snapshots_org
    ON dependency_snapshots(org_id);
CREATE INDEX IF NOT EXISTS idx_dep_snapshots_due
    ON dependency_snapshots(last_checked_at);
CREATE TABLE IF NOT EXISTS dependency_pins (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    snapshot_id INTEGER NOT NULL
        REFERENCES dependency_snapshots(id) ON DELETE CASCADE,
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    file TEXT NOT NULL DEFAULT '',
    line INTEGER NOT NULL DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dep_pins_identity
    ON dependency_pins(snapshot_id, ecosystem, lower(name), version);
CREATE INDEX IF NOT EXISTS idx_dep_pins_snapshot
    ON dependency_pins(snapshot_id);
CREATE TABLE IF NOT EXISTS dependency_alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id TEXT NOT NULL REFERENCES organizations(id),
    project_id TEXT REFERENCES projects(id),
    target_name TEXT NOT NULL,
    snapshot_id INTEGER REFERENCES dependency_snapshots(id),
    pin_id INTEGER REFERENCES dependency_pins(id),
    ecosystem TEXT NOT NULL,
    name TEXT NOT NULL,
    version TEXT NOT NULL,
    file TEXT NOT NULL DEFAULT '',
    line INTEGER NOT NULL DEFAULT 0,
    vuln_id TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'unknown',
    summary TEXT NOT NULL DEFAULT '',
    fixed_version TEXT,
    first_seen_at TEXT NOT NULL,
    last_seen_at TEXT NOT NULL,
    acknowledged_at TEXT,
    notified_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_dep_alerts_identity
    ON dependency_alerts(org_id, COALESCE(project_id, ''), target_name,
                         ecosystem, lower(name), version, vuln_id);
CREATE INDEX IF NOT EXISTS idx_dep_alerts_org_ack
    ON dependency_alerts(org_id, acknowledged_at);
CREATE INDEX IF NOT EXISTS idx_dep_alerts_snapshot
    ON dependency_alerts(snapshot_id);
"""


def ensure_tables(db) -> None:
    """Create the dependency-monitor tables if missing (idempotent)."""
    db.executescript(SCHEMA)
    # Migration for DBs created before channel fan-out existed.
    cols = {r[1] for r in db.execute(
        "PRAGMA table_info(dependency_alerts)")}
    if "notified_at" not in cols:
        db.execute("ALTER TABLE dependency_alerts"
                   " ADD COLUMN notified_at TEXT")
    db.commit()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%S+00:00", time.gmtime())


def _open_db(db):
    """Return (db, owned). Lazy import: database.DB_PATH freezes at import
    time from BRAIMSEC_DB, and tests pin that env var before importing."""
    if db is not None:
        return db, False
    from database import get_db  # noqa: E402
    return get_db(), True


def _norm_name(name: str) -> str:
    """PEP 503-style identity normalization (same rule sca dedupes with)."""
    return re.sub(r"[-_.]+", "-", name or "").lower()


def _pin_key(ecosystem, name, version):
    return (ecosystem, _norm_name(name), version)


def _require(value, field):
    value = (value or "").strip() if isinstance(value, str) else value
    if not value:
        raise ValueError(f"{field} is required")
    return value


# ---------------------------------------------------------------------------
# Capture
# ---------------------------------------------------------------------------

def _collect_pins(target_dir):
    """Parse every manifest under target_dir. Returns (pins, manifests).

    pins: de-duplicated [{ecosystem,name,version,file,line}] — identity
    is (ecosystem, normalized name, version), first location wins, same
    rule as sca.run_sca. Only pin metadata is kept, never file content.
    """
    manifests = sca.discover_manifests(target_dir)
    seen, pins = set(), []
    for abs_path, ecosystem in manifests:
        rel = os.path.relpath(abs_path, target_dir)
        parser = _PARSERS.get(ecosystem)
        if parser is None:
            continue
        try:
            packages = parser(abs_path, rel)
        except Exception as e:  # noqa: BLE001 - one bad manifest != no pins
            log.warning("dependency capture: parse failed for %s: %s",
                        rel, e)
            continue
        for pkg in packages:
            key = _pin_key(pkg.ecosystem, pkg.name, pkg.version)
            if key in seen:
                continue
            seen.add(key)
            pins.append({"ecosystem": pkg.ecosystem, "name": pkg.name,
                         "version": pkg.version, "file": pkg.file,
                         "line": int(pkg.line or 0)})
    pins.sort(key=lambda p: (p["ecosystem"], _norm_name(p["name"]),
                             p["version"]))
    return pins, len(manifests)


def capture_snapshot(org_id, project_id, target_name, scan_id, target_dir,
                     *, db=None, now_iso=None) -> dict:
    """Snapshot the pinned dependencies of ``target_dir`` for monitoring.

    Replaces any previous snapshot for the same (org, project, target).
    Raises ValueError on missing identity fields or a missing target
    directory — silently replacing a good snapshot with zero pins
    because a temp dir was already cleaned up would disable monitoring.
    """
    org_id = _require(org_id, "org_id")
    target_name = _require(target_name, "target_name")
    project_id = (project_id or "").strip() or None
    if not target_dir or not os.path.isdir(target_dir):
        raise ValueError(f"target_dir is not a directory: {target_dir!r}")
    pins, manifest_count = _collect_pins(target_dir)
    now = now_iso or _now_iso()

    db, owned = _open_db(db)
    try:
        ensure_tables(db)
        existing = db.execute(
            "SELECT * FROM dependency_snapshots WHERE org_id=?"
            " AND COALESCE(project_id,'')=COALESCE(?,'')"
            " AND target_name=?",
            (org_id, project_id, target_name)).fetchone()
        replaced = existing is not None
        pins_changed = True
        if replaced:
            old_keys = {_pin_key(r["ecosystem"], r["name"], r["version"])
                        for r in db.execute(
                            "SELECT ecosystem, name, version"
                            " FROM dependency_pins WHERE snapshot_id=?",
                            (existing["id"],))}
            pins_changed = old_keys != {
                _pin_key(p["ecosystem"], p["name"], p["version"])
                for p in pins}
            snapshot_id = existing["id"]
            db.execute(
                "UPDATE dependency_snapshots SET project_id=?, scan_id=?,"
                " updated_at=?,"
                " last_checked_at=CASE WHEN ? THEN NULL"
                "                      ELSE last_checked_at END,"
                " last_error=CASE WHEN ? THEN NULL ELSE last_error END"
                " WHERE id=?",
                (project_id, scan_id, now, int(pins_changed),
                 int(pins_changed), snapshot_id))
            db.execute("DELETE FROM dependency_pins WHERE snapshot_id=?",
                       (snapshot_id,))
        else:
            cur = db.execute(
                "INSERT INTO dependency_snapshots (org_id, project_id,"
                " target_name, scan_id, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?)",
                (org_id, project_id, target_name, scan_id, now, now))
            snapshot_id = cur.lastrowid

        pin_ids = {}
        for p in pins:
            cur = db.execute(
                "INSERT INTO dependency_pins (snapshot_id, ecosystem, name,"
                " version, file, line) VALUES (?,?,?,?,?,?)",
                (snapshot_id, p["ecosystem"], p["name"], p["version"],
                 p["file"], p["line"]))
            pin_ids[_pin_key(p["ecosystem"], p["name"], p["version"])] = \
                (cur.lastrowid, p)

        # Keep alert history attached to the (possibly new) pins; alerts
        # for pins that disappeared keep their identity columns and lose
        # only the pin link — history is never deleted by a recapture.
        alerts = db.execute(
            "SELECT id, ecosystem, name, version FROM dependency_alerts"
            " WHERE org_id=? AND COALESCE(project_id,'')=COALESCE(?,'')"
            " AND target_name=?",
            (org_id, project_id, target_name)).fetchall()
        for alert in alerts:
            match = pin_ids.get(_pin_key(alert["ecosystem"], alert["name"],
                                         alert["version"]))
            if match:
                pin_id, p = match
                db.execute(
                    "UPDATE dependency_alerts SET snapshot_id=?, pin_id=?,"
                    " file=?, line=? WHERE id=?",
                    (snapshot_id, pin_id, p["file"], p["line"], alert["id"]))
            else:
                db.execute(
                    "UPDATE dependency_alerts SET snapshot_id=?, pin_id=NULL"
                    " WHERE id=?", (snapshot_id, alert["id"]))
        db.commit()
    finally:
        if owned:
            db.close()

    ecosystems = {}
    for p in pins:
        ecosystems[p["ecosystem"]] = ecosystems.get(p["ecosystem"], 0) + 1
    return {"snapshot_id": snapshot_id, "org_id": org_id,
            "project_id": project_id, "target_name": target_name,
            "scan_id": scan_id, "manifests": manifest_count,
            "pins": len(pins), "ecosystems": ecosystems,
            "replaced": replaced, "pins_changed": pins_changed}


# ---------------------------------------------------------------------------
# OSV checking
# ---------------------------------------------------------------------------

def _default_query_osv(packages, deadline):
    """sca.query_osv semantics, but raises on network failure.

    sca.query_osv returns {} on failure, which a monitor cannot tell
    apart from "no vulnerabilities" — it would stamp the snapshot clean
    and skip it for a full interval. Raising lets check_snapshot record
    last_error and stay due. Same batching/endpoints as sca.
    """
    results = {}
    for i in range(0, len(packages), sca.BATCH_SIZE):
        if time.monotonic() > deadline:
            raise TimeoutError("OSV query time budget exhausted")
        chunk = packages[i:i + sca.BATCH_SIZE]
        payload = {"queries": [
            {"package": {"name": p.name, "ecosystem": p.ecosystem},
             "version": p.version} for p in chunk]}
        resp = sca._post_json(f"{sca.OSV_API_URL}/v1/querybatch",
                              payload, sca.OSV_TIMEOUT)
        for pkg, entry in zip(chunk, resp.get("results", [])):
            ids = [v.get("id") for v in (entry or {}).get("vulns", [])
                   if v.get("id")]
            if ids:
                results[id(pkg)] = ids
    return results


def _severity(vuln) -> str:
    """critical|high|medium|low|unknown from the OSV record.

    Prefers the raw GHSA/database severity (sca's finding severity
    collapses critical+high into 'error'); falls back to mapping sca's
    normalized severity so the column is never empty.
    """
    raw = str((vuln.get("database_specific") or {})
              .get("severity", "")).strip().lower()
    if raw in ("critical", "high", "low"):
        return raw
    if raw in ("moderate", "medium"):
        return "medium"
    return {"error": "high", "warning": "medium",
            "note": "low"}.get(sca._severity(vuln), "unknown")


def _fixed_version(vuln, package):
    """Best-effort 'fixed in' version for the pinned package.

    Like sca._fixed_version but also accepts the common OSV shape
    ``introduced: "0"`` (sca's prefix test rejects it, so its fixed
    version comes back None for most GHSA records). Among ranges for
    this package, prefer the one whose ``introduced`` is the longest
    prefix of our version (branch-specific fix, e.g. 3.2.x); a bare
    ``introduced: "0"`` range is the fallback.
    """
    best, best_len = None, -1
    for aff in vuln.get("affected", []) or []:
        pkg = aff.get("package", {})
        if pkg.get("ecosystem") != package.ecosystem:
            continue
        if _norm_name(pkg.get("name", "")) != _norm_name(package.name):
            continue
        for rng in aff.get("ranges", []) or []:
            if rng.get("type") != "ECOSYSTEM":
                continue
            introduced, fixed = None, None
            for ev in rng.get("events", []) or []:
                if "introduced" in ev:
                    introduced = ev["introduced"]
                if "fixed" in ev:
                    fixed = ev["fixed"]
            if not fixed:
                continue
            if introduced in (None, "", "0"):
                key_len = 0
            elif package.version.startswith(str(introduced)):
                key_len = len(str(introduced))
            else:
                continue
            if key_len > best_len:
                best, best_len = fixed, key_len
    return best


def _summary(vuln) -> str:
    summary = (vuln.get("summary") or "").strip()
    if not summary:
        details = (vuln.get("details") or "").strip()
        summary = details[:300] + ("…" if len(details) > 300 else "")
    return summary[:500] or "Known vulnerability"


def _record_error(db, snapshot_id, now, message):
    db.execute(
        "UPDATE dependency_snapshots SET last_attempt_at=?, last_error=?"
        " WHERE id=?", (now, str(message)[:500], snapshot_id))
    db.commit()


def check_snapshot(snapshot_id, *, query_osv_fn=None, fetch_details_fn=None,
                   deadline_s=None, db=None, now_iso=None) -> dict:
    """Re-query OSV for one snapshot's pins; create alerts for new vulns.

    Injectable OSV functions (tests / alternate transport):
    ``query_osv_fn(packages, deadline) -> {id(pkg): [vuln_id, ...]}``
    (a ``(ecosystem, name, version)`` tuple key is also accepted) and
    ``fetch_details_fn(vuln_ids, deadline) -> {vuln_id: vuln_dict}``.
    Either may raise to signal a network failure.

    Returns {snapshot_id, checked, pins, vulns_found, new_alerts,
    updated_alerts, error, last_checked_at}. ``checked`` is False on
    failure; old alerts are untouched and the snapshot stays due.
    Raises ValueError if the snapshot does not exist.
    """
    now = now_iso or _now_iso()
    db, owned = _open_db(db)
    try:
        ensure_tables(db)
        snap = db.execute(
            "SELECT * FROM dependency_snapshots WHERE id=?",
            (snapshot_id,)).fetchone()
        if snap is None:
            raise ValueError(f"unknown dependency snapshot: {snapshot_id!r}")
        snap = dict(snap)
        pins = [dict(r) for r in db.execute(
            "SELECT * FROM dependency_pins WHERE snapshot_id=?"
            " ORDER BY ecosystem, lower(name), version", (snapshot_id,))]

        result = {"snapshot_id": snapshot_id, "checked": False,
                  "pins": len(pins), "vulns_found": 0, "new_alerts": [],
                  "updated_alerts": 0, "error": None,
                  "last_checked_at": snap["last_checked_at"]}

        if not pins:
            db.execute(
                "UPDATE dependency_snapshots SET last_checked_at=?,"
                " last_attempt_at=?, last_error=NULL WHERE id=?",
                (now, now, snapshot_id))
            db.commit()
            result.update(checked=True, last_checked_at=now)
            return result

        using_default_query = query_osv_fn is None
        query_osv_fn = query_osv_fn or _default_query_osv
        fetch_details_fn = fetch_details_fn or sca.fetch_vuln_details
        if using_default_query and getattr(sca, "SCA_OFFLINE", False):
            _record_error(db, snapshot_id, now,
                          "SCA_OFFLINE=1: OSV check skipped")
            result["error"] = "offline"
            return result

        packages = [sca.Package(p["name"], p["version"], p["ecosystem"],
                                p["file"], p["line"]) for p in pins]
        deadline = time.monotonic() + (
            deadline_s if deadline_s is not None else sca.SCA_TIMEOUT)
        try:
            hits = query_osv_fn(packages, deadline) or {}
            per_pin = []          # [(pin, package, [vuln_id, ...])]
            all_ids = []
            for pin, pkg in zip(pins, packages):
                ids = hits.get(id(pkg)) or hits.get(
                    (pkg.ecosystem, pkg.name, pkg.version)) or []
                ids = list(dict.fromkeys(ids))
                if ids:
                    per_pin.append((pin, pkg, ids))
                    all_ids.extend(ids)
            all_ids = list(dict.fromkeys(all_ids))
            details = fetch_details_fn(all_ids, deadline) \
                if all_ids else {}
        except Exception as e:  # noqa: BLE001 - fail-soft, stay due
            log.warning("dependency check failed for snapshot %s: %s",
                        snapshot_id, e)
            _record_error(db, snapshot_id, now,
                          f"{type(e).__name__}: {e}")
            result["error"] = str(e)
            return result

        missing = [vid for vid in all_ids if not (details or {}).get(vid)]
        new_alerts, updated, found = [], 0, 0
        for pin, pkg, ids in per_pin:
            for vid in ids:
                vuln = (details or {}).get(vid)
                if not vuln:
                    continue  # detail fetch failed: never invent an alert
                found += 1
                severity = _severity(vuln)
                summary = _summary(vuln)
                fixed = _fixed_version(vuln, pkg)
                existing = db.execute(
                    "SELECT id FROM dependency_alerts WHERE org_id=?"
                    " AND COALESCE(project_id,'')=COALESCE(?,'')"
                    " AND target_name=? AND ecosystem=?"
                    " AND lower(name)=lower(?) AND version=? AND vuln_id=?",
                    (snap["org_id"], snap["project_id"],
                     snap["target_name"], pin["ecosystem"], pin["name"],
                     pin["version"], vid)).fetchone()
                if existing:
                    # Refresh liveness/details only: first_seen_at and
                    # acknowledged_at are history, never reset.
                    db.execute(
                        "UPDATE dependency_alerts SET snapshot_id=?,"
                        " pin_id=?, file=?, line=?, severity=?, summary=?,"
                        " fixed_version=?, last_seen_at=? WHERE id=?",
                        (snapshot_id, pin["id"], pin["file"], pin["line"],
                         severity, summary, fixed, now, existing["id"]))
                    updated += 1
                else:
                    cur = db.execute(
                        "INSERT INTO dependency_alerts (org_id, project_id,"
                        " target_name, snapshot_id, pin_id, ecosystem, name,"
                        " version, file, line, vuln_id, severity, summary,"
                        " fixed_version, first_seen_at, last_seen_at)"
                        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                        (snap["org_id"], snap["project_id"],
                         snap["target_name"], snapshot_id, pin["id"],
                         pin["ecosystem"], pin["name"], pin["version"],
                         pin["file"], pin["line"], vid, severity, summary,
                         fixed, now, now))
                    new_alerts.append(dict(db.execute(
                        "SELECT * FROM dependency_alerts WHERE id=?",
                        (cur.lastrowid,)).fetchone()))

        if missing:
            # Partial success: keep the alerts we could verify, but do
            # not stamp the snapshot checked — the missing vulns must be
            # retried next sweep (dedupe makes the retry cheap).
            message = ("vuln details unavailable for: "
                       + ", ".join(missing[:10]))
            db.execute(
                "UPDATE dependency_snapshots SET last_attempt_at=?,"
                " last_error=? WHERE id=?",
                (now, message[:500], snapshot_id))
            result["error"] = message
        else:
            db.execute(
                "UPDATE dependency_snapshots SET last_checked_at=?,"
                " last_attempt_at=?, last_error=NULL WHERE id=?",
                (now, now, snapshot_id))
            result.update(checked=True, last_checked_at=now)
        db.commit()
        result.update(vulns_found=found, new_alerts=new_alerts,
                      updated_alerts=updated)
        return result
    finally:
        if owned:
            db.close()


def check_all_due(max_age_hours=24, *, query_osv_fn=None,
                  fetch_details_fn=None, limit=100, db=None,
                  now_iso=None) -> dict:
    """Check every snapshot not successfully checked within the window.

    Never raises: one snapshot's failure is recorded and the sweep
    continues. Failed snapshots stay due but rotate to the back of the
    queue (ordered by last attempt) so they cannot starve the rest
    when ``limit`` truncates the sweep.
    """
    if max_age_hours is None or max_age_hours < 0:
        raise ValueError("max_age_hours must be >= 0")
    now_dt = (datetime.fromisoformat(now_iso) if now_iso
              else datetime.now(timezone.utc))
    now = now_iso or now_dt.strftime("%Y-%m-%dT%H:%M:%S+00:00")
    cutoff = (now_dt - timedelta(hours=max_age_hours)).strftime(
        "%Y-%m-%dT%H:%M:%S+00:00")

    db, owned = _open_db(db)
    try:
        ensure_tables(db)
        due_ids = [r["id"] for r in db.execute(
            "SELECT id FROM dependency_snapshots"
            " WHERE last_checked_at IS NULL OR last_checked_at <= ?"
            " ORDER BY COALESCE(last_attempt_at, last_checked_at, '') ASC,"
            " id ASC LIMIT ?",
            (cutoff, int(limit)))]
        out = {"due": len(due_ids), "checked": 0, "failed": 0,
               "new_alerts": [], "results": []}
        for snapshot_id in due_ids:
            try:
                res = check_snapshot(
                    snapshot_id, query_osv_fn=query_osv_fn,
                    fetch_details_fn=fetch_details_fn, db=db, now_iso=now)
            except Exception as e:  # noqa: BLE001 - sweep must survive
                log.exception("dependency sweep: snapshot %s crashed",
                              snapshot_id)
                res = {"snapshot_id": snapshot_id, "checked": False,
                       "new_alerts": [], "error": str(e)}
            out["results"].append({
                "snapshot_id": snapshot_id,
                "checked": res["checked"],
                "new_alerts": len(res["new_alerts"]),
                "error": res["error"]})
            out["new_alerts"].extend(res["new_alerts"])
            if res["checked"]:
                out["checked"] += 1
            else:
                out["failed"] += 1
        return out
    finally:
        if owned:
            db.close()


# ---------------------------------------------------------------------------
# Dashboard reads / acknowledgement
# ---------------------------------------------------------------------------

def list_monitoring(org_id, project_id=None, *, db=None,
                    alerts_limit=200) -> dict:
    """Snapshots + alerts for the dashboard.

    ``project_id=None`` means all projects; pass ``''`` for snapshots
    captured without a project. Alerts are unacknowledged-first, then
    newest first.
    """
    org_id = _require(org_id, "org_id")
    db, owned = _open_db(db)
    try:
        ensure_tables(db)
        snap_sql = (
            "SELECT s.*, "
            " (SELECT COUNT(*) FROM dependency_pins p"
            "   WHERE p.snapshot_id=s.id) AS pins_count,"
            " (SELECT COUNT(*) FROM dependency_alerts a"
            "   WHERE a.snapshot_id=s.id) AS alerts_total,"
            " (SELECT COUNT(*) FROM dependency_alerts a"
            "   WHERE a.snapshot_id=s.id"
            "     AND a.acknowledged_at IS NULL)"
            "   AS unacknowledged_alerts"
            " FROM dependency_snapshots s WHERE s.org_id=?")
        alert_sql = ("SELECT * FROM dependency_alerts WHERE org_id=?")
        params = [org_id]
        if project_id is not None:
            snap_sql += " AND COALESCE(s.project_id,'')=?"
            alert_sql += " AND COALESCE(project_id,'')=?"
            params.append(project_id)
        snapshots = [dict(r) for r in db.execute(
            snap_sql + " ORDER BY s.target_name, s.id", params)]
        alerts = [dict(r) for r in db.execute(
            alert_sql + " ORDER BY acknowledged_at IS NOT NULL,"
            " first_seen_at DESC, id DESC LIMIT ?",
            params + [int(alerts_limit)])]
    finally:
        if owned:
            db.close()
    latest = max((s["last_checked_at"] for s in snapshots
                  if s["last_checked_at"]), default=None)
    return {
        "org_id": org_id,
        "project_id": project_id,
        "snapshots": snapshots,
        "alerts": alerts,
        "totals": {
            "snapshots": len(snapshots),
            "pins": sum(s["pins_count"] for s in snapshots),
            "alerts": sum(s["alerts_total"] for s in snapshots),
            "unacknowledged_alerts": sum(
                s["unacknowledged_alerts"] for s in snapshots),
            "latest_checked_at": latest,
        },
    }


def acknowledge_alert(org_id, alert_id, *, db=None, now_iso=None):
    """Mark one alert acknowledged. Returns the alert dict, or None if
    it does not exist for this org. Idempotent: re-acknowledging keeps
    the original timestamp."""
    org_id = _require(org_id, "org_id")
    now = now_iso or _now_iso()
    db, owned = _open_db(db)
    try:
        ensure_tables(db)
        db.execute(
            "UPDATE dependency_alerts SET acknowledged_at=?"
            " WHERE id=? AND org_id=? AND acknowledged_at IS NULL",
            (now, alert_id, org_id))
        db.commit()
        row = db.execute(
            "SELECT * FROM dependency_alerts WHERE id=? AND org_id=?",
            (alert_id, org_id)).fetchone()
        return dict(row) if row else None
    finally:
        if owned:
            db.close()


# ---------------------------------------------------------------------------
# Channel fan-out (email/Telegram/Slack/Teams via alert_fanout)
# ---------------------------------------------------------------------------

_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3,
             "unknown": 4}
_SEV_AR = {"critical": "حرجة", "high": "عالية", "medium": "متوسطة",
           "low": "منخفضة", "unknown": "غير معروفة"}
_MAX_LISTED = 10


def _texts(payload: dict) -> dict:
    """Human texts for a dependency.vuln payload (also used by resend)."""
    import html as _html
    alerts = payload.get("alerts") or []
    n = payload.get("count") or len(alerts)
    sev = _SEV_AR.get(payload.get("severity") or "unknown", "غير معروفة")
    lines = []
    for a in alerts[:_MAX_LISTED]:
        fix = (f" — الإصلاح في {a['fixed_version']}"
               if a.get("fixed_version") else "")
        lines.append(
            f"• [{a.get('severity')}] {a.get('name')} {a.get('version')}"
            f" ({a.get('ecosystem')}) — {a.get('vuln_id')} "
            f"في «{a.get('target_name')}»{fix}")
    more = f"\n…و{n - _MAX_LISTED} أخرى" if n > _MAX_LISTED else ""
    body = "\n".join(lines) + more
    html_rows = "".join(
        f"<li>[{_html.escape(str(a.get('severity')))}] "
        f"<b>{_html.escape(str(a.get('name')))} "
        f"{_html.escape(str(a.get('version')))}</b> "
        f"({_html.escape(str(a.get('ecosystem')))}) — "
        f"{_html.escape(str(a.get('vuln_id')))} في "
        f"«{_html.escape(str(a.get('target_name')))}»"
        + (f" — الإصلاح في {_html.escape(str(a['fixed_version']))}"
           if a.get("fixed_version") else "")
        + "</li>"
        for a in alerts[:_MAX_LISTED])
    return {
        "telegram": (f"🧩 BraimSec: {n} ثغرة تبعيات جديدة ({sev})\n"
                     f"{body}"),
        "slack": (f":jigsaw: *BraimSec: {n} ثغرة تبعيات جديدة "
                  f"({sev})*\n{body}"),
        "email_subject": (f"🧩 BraimSec: {n} ثغرة تبعيات جديدة "
                          f"({sev})"),
        "email_text": (f"BraimSec: ظهرت {n} ثغرة جديدة في تبعيات "
                       f"مشاريعك (أعلى خطورة: {sev})\n\n{body}\n\n"
                       "راجع لوحة التحكم للتفاصيل والإقرار."),
        "email_html": ('<html dir="rtl" lang="ar"><body '
                       'style="font-family:sans-serif">'
                       "<h2>🧩 BraimSec: ثغرات تبعيات جديدة</h2>"
                       f"<p>{n} ثغرة جديدة (أعلى خطورة: {sev})</p>"
                       f"<ul>{html_rows}</ul>"
                       "<p>راجع لوحة التحكم للتفاصيل والإقرار.</p>"
                       "</body></html>"),
        "teams_title": f"🧩 BraimSec: {n} ثغرة تبعيات جديدة ({sev})",
        "teams_facts": [("العدد", str(n)), ("أعلى خطورة", sev)] + [
            (f"{a.get('name')} {a.get('version')}",
             str(a.get("vuln_id"))) for a in alerts[:5]],
    }


try:
    from alert_fanout import register_text_builder as _register
    _register("dependency.vuln", _texts)
except Exception:  # noqa: BLE001 - registration must not break import
    log.exception("dependency text builder registration failed")


def dispatch_alert_notifications(db=None, *, now_iso=None) -> dict:
    """Fan out never-notified dependency alerts, grouped per org.

    Dedupe/no-spam contract:
    - only alerts with ``notified_at IS NULL`` and not acknowledged;
    - one grouped message per org per call (not one per vuln);
    - ``notified_at`` is stamped only when at least one channel
      delivery was attempted — an org with no channel configured yet
      keeps its alerts pending, so adding an email/Telegram channel
      later delivers one grouped digest instead of losing them;
    - failed deliveries are recorded in ``notifications`` (resendable)
      and still count as notified: retrying the whole digest daily
      because one channel is down would spam the working channels.

    Opt-outs are the channels themselves: disabled alert emails are
    skipped by the fan-out, and no configured channel = no message.
    Never raises. Returns {orgs, alerts, notified, pending_no_channel}.
    """
    now = now_iso or _now_iso()
    db, owned = _open_db(db)
    out = {"orgs": 0, "alerts": 0, "notified": 0,
           "pending_no_channel": 0}
    try:
        ensure_tables(db)
        rows = [dict(r) for r in db.execute(
            "SELECT * FROM dependency_alerts"
            " WHERE notified_at IS NULL AND acknowledged_at IS NULL"
            " ORDER BY org_id, first_seen_at, id")]
        by_org: dict[str, list[dict]] = {}
        for row in rows:
            by_org.setdefault(row["org_id"], []).append(row)
        for org_id, alerts in by_org.items():
            out["orgs"] += 1
            out["alerts"] += len(alerts)
            alerts.sort(key=lambda a: (
                _SEV_RANK.get(a.get("severity") or "unknown", 4),
                a.get("first_seen_at") or ""))
            severity = alerts[0].get("severity") or "unknown"
            payload = {
                "event": "dependency.vuln",
                "count": len(alerts),
                "severity": severity,
                "alerts": [{
                    "id": a["id"], "target_name": a["target_name"],
                    "ecosystem": a["ecosystem"], "name": a["name"],
                    "version": a["version"], "vuln_id": a["vuln_id"],
                    "severity": a["severity"],
                    "fixed_version": a.get("fixed_version"),
                } for a in alerts],
            }
            snapshot_id = alerts[0].get("snapshot_id")
            try:
                from alert_fanout import fan_out  # noqa: E402
                attempted = fan_out(
                    db, org_id, event="dependency.vuln",
                    scan_id=f"dependency:{snapshot_id or org_id}",
                    severity=severity, count=len(alerts),
                    webhook_url="", payload=payload)
            except Exception:  # noqa: BLE001 - sweep must survive
                log.exception("dependency alert fan-out failed for %s",
                              org_id)
                continue
            if attempted:
                marks = ",".join("?" * len(alerts))
                db.execute(
                    f"UPDATE dependency_alerts SET notified_at=?"
                    f" WHERE id IN ({marks})",
                    [now] + [a["id"] for a in alerts])
                db.commit()
                out["notified"] += len(alerts)
            else:
                out["pending_no_channel"] += len(alerts)
        return out
    except Exception:  # noqa: BLE001 - never break the beat task
        log.exception("dependency alert dispatch crashed")
        return out
    finally:
        if owned:
            db.close()
