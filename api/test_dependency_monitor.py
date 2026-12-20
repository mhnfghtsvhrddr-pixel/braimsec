"""Tests for api/dependency_monitor.py (continuous OSV re-checking).

OSV is always mocked via the injectable query/details functions — no
network. The shared session DB is used (BRAIMSEC_DB pinned by
test_async_queue.py in full runs; setdefault here for standalone runs),
so every test uses unique org ids and cleans its rows up afterwards:
leftover dependency rows would be swept by check_all_due in other
tests. The check_all_due tests additionally wipe the dependency tables
first (same pattern as test_schedules' DELETE FROM schedules), because
the sweep is intentionally global.
"""
import os
import sys
import tempfile
import uuid

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-depmon-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-depmon-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import dependency_monitor as dm  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()

T0 = "2026-12-20T00:00:00+00:00"
T1 = "2026-12-21T00:00:00+00:00"
T2 = "2026-12-22T00:00:00+00:00"

_ORGS = []


def _org():
    org = f"depmon-{uuid.uuid4().hex[:12]}"
    db = get_db()
    try:
        db.execute(
            "INSERT INTO organizations (id, name, plan, status, created_at)"
            " VALUES (?,?, 'free', 'active', ?)", (org, org, T0))
        db.commit()
    finally:
        db.close()
    _ORGS.append(org)
    return org


@pytest.fixture(autouse=True)
def _cleanup():
    yield
    if not _ORGS:
        return
    db = get_db()
    try:
        marks = ",".join("?" * len(_ORGS))
        db.execute(f"DELETE FROM dependency_alerts WHERE org_id IN ({marks})",
                   _ORGS)
        db.execute(
            "DELETE FROM dependency_pins WHERE snapshot_id IN"
            f" (SELECT id FROM dependency_snapshots WHERE org_id IN ({marks}))",
            _ORGS)
        db.execute(
            f"DELETE FROM dependency_snapshots WHERE org_id IN ({marks})",
            _ORGS)
        db.execute(f"DELETE FROM organizations WHERE id IN ({marks})", _ORGS)
        db.commit()
    finally:
        db.close()
        _ORGS.clear()


def _wipe_dependency_tables():
    db = get_db()
    try:
        dm.ensure_tables(db)
        db.execute("DELETE FROM dependency_alerts")
        db.execute("DELETE FROM dependency_pins")
        db.execute("DELETE FROM dependency_snapshots")
        db.commit()
    finally:
        db.close()


def _target(tmp_path, files):
    """Uid-suffixed target dir (tmp_path names repeat across runs)."""
    root = tmp_path / uuid.uuid4().hex[:8]
    root.mkdir()
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return str(root)


REQ = "requests==2.19.0\nflask==2.0.1\nrequests==2.19.0\nnumpy>=1.0\n"


def _vuln(vid, ecosystem, name, fixed=None, severity="HIGH",
          summary="Bad thing"):
    affected = [{"package": {"ecosystem": ecosystem, "name": name},
                 "ranges": [{"type": "ECOSYSTEM", "events": [
                     {"introduced": "0"}] +
                     ([{"fixed": fixed}] if fixed else [])}]}]
    return {"id": vid, "summary": summary, "affected": affected,
            "database_specific": {"severity": severity}}


def _query(mapping):
    """mapping: {(ecosystem, name, version): [vuln_id, ...]}"""
    def fn(packages, deadline):
        return {id(p): mapping[(p.ecosystem, p.name, p.version)]
                for p in packages
                if (p.ecosystem, p.name, p.version) in mapping}
    return fn


def _details(records):
    def fn(vuln_ids, deadline):
        return {vid: records[vid] for vid in vuln_ids if vid in records}
    return fn


def _snapshot_row(snapshot_id):
    db = get_db()
    try:
        return dict(db.execute(
            "SELECT * FROM dependency_snapshots WHERE id=?",
            (snapshot_id,)).fetchone())
    finally:
        db.close()


# ------------------------------------------------------------------ capture

def test_capture_parses_dedupes_and_counts(tmp_path):
    org = _org()
    target = _target(tmp_path, {
        "requirements.txt": REQ,
        "package-lock.json": (
            '{"lockfileVersion": 3, "packages": {\n'
            '  "": {"name": "app", "version": "1.0.0"},\n'
            '  "node_modules/lodash": {\n'
            '    "version": "4.17.20"\n  }\n}}\n'),
    })
    out = dm.capture_snapshot(org, "proj-1", "app", "scan-1", target,
                              now_iso=T0)
    # requests deduped, numpy range skipped, lodash from lockfile
    assert out["pins"] == 3
    assert out["manifests"] == 2
    assert out["ecosystems"] == {"PyPI": 2, "npm": 1}
    assert out["replaced"] is False and out["pins_changed"] is True

    listing = dm.list_monitoring(org)
    snap = listing["snapshots"][0]
    assert snap["scan_id"] == "scan-1" and snap["project_id"] == "proj-1"
    assert snap["pins_count"] == 3
    assert snap["last_checked_at"] is None
    assert listing["totals"]["pins"] == 3

    db = get_db()
    try:
        pins = [dict(r) for r in db.execute(
            "SELECT * FROM dependency_pins WHERE snapshot_id=?"
            " ORDER BY ecosystem, name", (out["snapshot_id"],))]
    finally:
        db.close()
    by_name = {p["name"]: p for p in pins}
    assert by_name["requests"]["version"] == "2.19.0"
    assert by_name["requests"]["file"] == "requirements.txt"
    assert by_name["requests"]["line"] == 1
    assert by_name["lodash"]["file"] == "package-lock.json"
    # pin metadata only — no source/content column exists to leak code
    assert set(pins[0]) == {"id", "snapshot_id", "ecosystem", "name",
                            "version", "file", "line"}


def test_capture_replaces_snapshot_and_resets_check_only_on_change(tmp_path):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    first = dm.capture_snapshot(org, None, "app", "scan-1", target,
                                now_iso=T0)
    dm.check_snapshot(first["snapshot_id"],
                      query_osv_fn=_query({}),
                      fetch_details_fn=_details({}), now_iso=T0)
    assert _snapshot_row(first["snapshot_id"])["last_checked_at"] == T0

    # unchanged pins: same snapshot, check stamp kept (no redundant OSV)
    again = dm.capture_snapshot(org, None, "app", "scan-2", target,
                                now_iso=T1)
    assert again["snapshot_id"] == first["snapshot_id"]
    assert again["replaced"] is True and again["pins_changed"] is False
    row = _snapshot_row(first["snapshot_id"])
    assert row["scan_id"] == "scan-2" and row["last_checked_at"] == T0
    assert row["created_at"] == T0 and row["updated_at"] == T1

    # changed pins: due immediately again
    with open(os.path.join(target, "requirements.txt"), "w") as f:
        f.write("requests==2.20.0\n")
    changed = dm.capture_snapshot(org, None, "app", "scan-3", target,
                                  now_iso=T2)
    assert changed["pins_changed"] is True and changed["pins"] == 1
    assert _snapshot_row(first["snapshot_id"])["last_checked_at"] is None


def test_capture_missing_dir_raises_and_keeps_snapshot(tmp_path):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    dm.capture_snapshot(org, None, "app", "scan-1", target, now_iso=T0)
    with pytest.raises(ValueError):
        dm.capture_snapshot(org, None, "app", "scan-2",
                            os.path.join(target, "gone"), now_iso=T1)
    listing = dm.list_monitoring(org)
    assert listing["totals"]["snapshots"] == 1
    assert listing["totals"]["pins"] == 2  # old snapshot untouched


# -------------------------------------------------------------------- check

def test_check_creates_alert_once_and_ack_survives_recheck(tmp_path):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    snap = dm.capture_snapshot(org, "proj-1", "app", "scan-1", target,
                               now_iso=T0)
    query = _query({("PyPI", "requests", "2.19.0"): ["GHSA-xxxx"]})
    details = _details({"GHSA-xxxx": _vuln(
        "GHSA-xxxx", "PyPI", "requests", fixed="2.20.0",
        severity="CRITICAL", summary="Header leak")})

    res = dm.check_snapshot(snap["snapshot_id"], query_osv_fn=query,
                            fetch_details_fn=details, now_iso=T0)
    assert res["checked"] is True and res["vulns_found"] == 1
    assert len(res["new_alerts"]) == 1
    alert = res["new_alerts"][0]
    assert alert["vuln_id"] == "GHSA-xxxx"
    assert alert["severity"] == "critical"
    assert alert["summary"] == "Header leak"
    assert alert["fixed_version"] == "2.20.0"
    assert alert["first_seen_at"] == T0 and alert["last_seen_at"] == T0
    assert alert["acknowledged_at"] is None
    assert _snapshot_row(snap["snapshot_id"])["last_checked_at"] == T0

    acked = dm.acknowledge_alert(org, alert["id"], now_iso=T1)
    assert acked["acknowledged_at"] == T1

    res2 = dm.check_snapshot(snap["snapshot_id"], query_osv_fn=query,
                             fetch_details_fn=details, now_iso=T2)
    assert res2["new_alerts"] == [] and res2["updated_alerts"] == 1
    listing = dm.list_monitoring(org)
    assert listing["totals"]["alerts"] == 1
    assert listing["totals"]["unacknowledged_alerts"] == 0
    kept = listing["alerts"][0]
    assert kept["first_seen_at"] == T0          # history preserved
    assert kept["last_seen_at"] == T2           # liveness refreshed
    assert kept["acknowledged_at"] == T1        # ack not resurrected


def test_check_network_failure_is_fail_soft(tmp_path):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    snap = dm.capture_snapshot(org, None, "app", "scan-1", target,
                               now_iso=T0)
    query = _query({("PyPI", "requests", "2.19.0"): ["GHSA-xxxx"]})
    details = _details({"GHSA-xxxx": _vuln("GHSA-xxxx", "PyPI", "requests")})
    dm.check_snapshot(snap["snapshot_id"], query_osv_fn=query,
                      fetch_details_fn=details, now_iso=T0)

    def boom(packages, deadline):
        raise ConnectionError("osv unreachable")

    res = dm.check_snapshot(snap["snapshot_id"], query_osv_fn=boom,
                            fetch_details_fn=details, now_iso=T1)
    assert res["checked"] is False and res["new_alerts"] == []
    assert "osv unreachable" in res["error"]
    row = _snapshot_row(snap["snapshot_id"])
    assert row["last_checked_at"] == T0       # stays due for retry
    assert "ConnectionError" in row["last_error"]
    assert row["last_attempt_at"] == T1
    # pre-existing alert neither deleted nor duplicated
    assert dm.list_monitoring(org)["totals"]["alerts"] == 1


def test_check_missing_details_creates_no_fake_alert(tmp_path):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    snap = dm.capture_snapshot(org, None, "app", "scan-1", target,
                               now_iso=T0)
    query = _query({("PyPI", "requests", "2.19.0"): ["GHSA-yyyy"]})

    res = dm.check_snapshot(snap["snapshot_id"], query_osv_fn=query,
                            fetch_details_fn=_details({}), now_iso=T0)
    assert res["checked"] is False and res["new_alerts"] == []
    assert "GHSA-yyyy" in res["error"]
    assert _snapshot_row(snap["snapshot_id"])["last_checked_at"] is None
    assert dm.list_monitoring(org)["totals"]["alerts"] == 0

    # retry once details are available -> alert appears, stamp set
    details = _details({"GHSA-yyyy": _vuln("GHSA-yyyy", "PyPI", "requests",
                                           severity="MODERATE")})
    res2 = dm.check_snapshot(snap["snapshot_id"], query_osv_fn=query,
                             fetch_details_fn=details, now_iso=T1)
    assert res2["checked"] is True and len(res2["new_alerts"]) == 1
    assert res2["new_alerts"][0]["severity"] == "medium"
    assert _snapshot_row(snap["snapshot_id"])["last_error"] is None


def test_default_query_raises_on_network_instead_of_clean(tmp_path,
                                                          monkeypatch):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    snap = dm.capture_snapshot(org, None, "app", "scan-1", target,
                               now_iso=T0)

    def boom(url, payload, timeout):
        raise ConnectionError("dns failed")

    monkeypatch.setattr(dm.sca, "_post_json", boom)
    monkeypatch.setattr(dm.sca, "SCA_OFFLINE", False)
    res = dm.check_snapshot(snap["snapshot_id"], now_iso=T1)
    assert res["checked"] is False and res["new_alerts"] == []
    row = _snapshot_row(snap["snapshot_id"])
    assert row["last_checked_at"] is None
    assert "dns failed" in row["last_error"]


def test_check_unknown_snapshot_and_empty_pins(tmp_path):
    with pytest.raises(ValueError):
        dm.check_snapshot(999999999)
    org = _org()
    target = _target(tmp_path, {"README.md": "no manifests\n"})
    snap = dm.capture_snapshot(org, None, "empty", "scan-1", target,
                               now_iso=T0)
    assert snap["pins"] == 0
    res = dm.check_snapshot(snap["snapshot_id"], now_iso=T1)
    assert res["checked"] is True and res["new_alerts"] == []
    assert _snapshot_row(snap["snapshot_id"])["last_checked_at"] == T1


def test_upgraded_pin_gets_own_alert_old_history_kept(tmp_path):
    org = _org()
    target = _target(tmp_path, {"requirements.txt": "requests==2.19.0\n"})
    snap = dm.capture_snapshot(org, None, "app", "scan-1", target,
                               now_iso=T0)
    dm.check_snapshot(
        snap["snapshot_id"],
        query_osv_fn=_query({("PyPI", "requests", "2.19.0"): ["GHSA-a"]}),
        fetch_details_fn=_details(
            {"GHSA-a": _vuln("GHSA-a", "PyPI", "requests")}),
        now_iso=T0)

    with open(os.path.join(target, "requirements.txt"), "w") as f:
        f.write("requests==2.20.0\n")
    dm.capture_snapshot(org, None, "app", "scan-2", target, now_iso=T1)
    res = dm.check_snapshot(
        snap["snapshot_id"],
        query_osv_fn=_query({("PyPI", "requests", "2.20.0"): ["GHSA-b"]}),
        fetch_details_fn=_details(
            {"GHSA-b": _vuln("GHSA-b", "PyPI", "requests")}),
        now_iso=T1)
    assert len(res["new_alerts"]) == 1
    alerts = {a["vuln_id"]: a for a in dm.list_monitoring(org)["alerts"]}
    assert set(alerts) == {"GHSA-a", "GHSA-b"}
    assert alerts["GHSA-a"]["version"] == "2.19.0"
    assert alerts["GHSA-a"]["pin_id"] is None       # pin gone, history kept
    assert alerts["GHSA-b"]["pin_id"] is not None


# --------------------------------------------------------------- check_all

def test_check_all_due_respects_window_and_aggregates(tmp_path):
    _wipe_dependency_tables()
    org = _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    snap = dm.capture_snapshot(org, None, "app", "scan-1", target,
                               now_iso=T0)
    query = _query({("PyPI", "flask", "2.0.1"): ["GHSA-flask"]})
    details = _details({"GHSA-flask": _vuln("GHSA-flask", "PyPI", "flask")})

    out = dm.check_all_due(24, query_osv_fn=query, fetch_details_fn=details,
                           now_iso=T0)
    assert out["due"] == 1 and out["checked"] == 1 and out["failed"] == 0
    assert len(out["new_alerts"]) == 1
    assert out["new_alerts"][0]["snapshot_id"] == snap["snapshot_id"]

    # fresh: not due again inside the window
    out2 = dm.check_all_due(24, query_osv_fn=query,
                            fetch_details_fn=details,
                            now_iso="2026-12-20T12:00:00+00:00")
    assert out2["due"] == 0 and out2["new_alerts"] == []

    # stale after the window: due, but no duplicate alert
    out3 = dm.check_all_due(24, query_osv_fn=query,
                            fetch_details_fn=details, now_iso=T2)
    assert out3["due"] == 1 and out3["checked"] == 1
    assert out3["new_alerts"] == []


def test_check_all_due_failure_does_not_stop_sweep(tmp_path):
    _wipe_dependency_tables()
    org = _org()
    t1 = _target(tmp_path, {"requirements.txt": "requests==2.19.0\n"})
    t2 = _target(tmp_path, {"requirements.txt": "flask==2.0.1\n"})
    dm.capture_snapshot(org, None, "bad", "scan-1", t1, now_iso=T0)
    good = dm.capture_snapshot(org, None, "good", "scan-2", t2, now_iso=T0)

    def flaky(packages, deadline):
        if any(p.name == "requests" for p in packages):
            raise ConnectionError("boom")
        return {id(p): ["GHSA-flask"] for p in packages}

    details = _details({"GHSA-flask": _vuln("GHSA-flask", "PyPI", "flask")})
    out = dm.check_all_due(24, query_osv_fn=flaky, fetch_details_fn=details,
                           now_iso=T0)
    assert out["due"] == 2 and out["checked"] == 1 and out["failed"] == 1
    assert len(out["new_alerts"]) == 1
    assert out["new_alerts"][0]["snapshot_id"] == good["snapshot_id"]


# ------------------------------------------------------------------- reads

def test_list_monitoring_filters_and_org_isolation(tmp_path):
    org, other = _org(), _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    dm.capture_snapshot(org, "proj-1", "app", "scan-1", target, now_iso=T0)
    dm.capture_snapshot(org, None, "side", "scan-2", target, now_iso=T0)
    dm.capture_snapshot(other, "proj-1", "app", "scan-3", target, now_iso=T0)

    all_org = dm.list_monitoring(org)
    assert all_org["totals"]["snapshots"] == 2
    assert all_org["totals"]["latest_checked_at"] is None
    only_proj = dm.list_monitoring(org, project_id="proj-1")
    assert [s["target_name"] for s in only_proj["snapshots"]] == ["app"]
    no_proj = dm.list_monitoring(org, project_id="")
    assert [s["target_name"] for s in no_proj["snapshots"]] == ["side"]
    assert dm.list_monitoring(other)["totals"]["snapshots"] == 1


def test_acknowledge_wrong_org_and_idempotent(tmp_path):
    org, other = _org(), _org()
    target = _target(tmp_path, {"requirements.txt": REQ})
    snap = dm.capture_snapshot(org, None, "app", "scan-1", target,
                               now_iso=T0)
    res = dm.check_snapshot(
        snap["snapshot_id"],
        query_osv_fn=_query({("PyPI", "requests", "2.19.0"): ["GHSA-a"]}),
        fetch_details_fn=_details(
            {"GHSA-a": _vuln("GHSA-a", "PyPI", "requests")}),
        now_iso=T0)
    alert_id = res["new_alerts"][0]["id"]
    assert dm.acknowledge_alert(other, alert_id, now_iso=T1) is None
    assert dm.acknowledge_alert(org, 999999999, now_iso=T1) is None
    first = dm.acknowledge_alert(org, alert_id, now_iso=T1)
    second = dm.acknowledge_alert(org, alert_id, now_iso=T2)
    assert first["acknowledged_at"] == T1
    assert second["acknowledged_at"] == T1  # original stamp kept
