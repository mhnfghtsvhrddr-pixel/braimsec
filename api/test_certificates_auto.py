"""Tests for automatic security-scan certificates (api/certificates.py).

- issuance only for completed scans with no critical/high findings
  (both engine vocabularies: error/warning and critical/high)
- idempotent per scan; unique BS-YYYY-MMDD-NNN numbers
- public verification (exact number, no auth, no sensitive fields)
- expiry computed from expires_at; revocation truthful in verification
- manual website/API issuance: admin-only, same eligibility rule
- org isolation on list/revoke; certificate HTML + QR rendering
"""
import os
import sys
import tempfile
import uuid
from datetime import datetime, timedelta, timezone

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-certs-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-certs-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import certificates as certmod  # noqa: E402
from billing import (create_org, ensure_owner_org, provision_key,  # noqa: E402
                     seed_plans)
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
client = TestClient(main.app)


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


@pytest.fixture()
def ctx():
    ensure_owner_org()
    uid = uuid.uuid4().hex[:8]
    org = create_org(f"CertAutoCo_{uid}", plan="free")
    other = create_org(f"CertAutoOther_{uid}", plan="free")
    keys = {
        "admin": provision_key(org, f"ca-admin-{uid}", actor="owner",
                               role="admin"),
        "member": provision_key(org, f"ca-member-{uid}", actor="owner",
                                role="member"),
        "viewer": provision_key(org, f"ca-viewer-{uid}", actor="owner",
                                role="viewer"),
        "o_admin": provision_key(other, f"ca-o-admin-{uid}", actor="owner",
                                 role="admin"),
    }
    yield {"org": org, "other": other, "uid": uid, **keys}
    # Shared session DB: remove every row this module created so other
    # modules never see our certificates/scans (AGENTS.md rule).
    db = get_db()
    try:
        db.execute("DELETE FROM certificates WHERE org_id IN (?,?)",
                   (org, other))
        db.execute("DELETE FROM findings WHERE scan_id IN"
                   " (SELECT id FROM scans WHERE org_id IN (?,?))",
                   (org, other))
        db.execute("DELETE FROM scans WHERE org_id IN (?,?)", (org, other))
        db.commit()
    finally:
        db.close()


def _h(key):
    return {"X-API-Key": key}


def _scan(ctx, status="done", severities=(), target="acme-app"):
    scan_id = uuid.uuid4().hex[:12]
    now = datetime.now(timezone.utc).isoformat()
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, target_name, status,"
            " created_at, finished_at, total_findings)"
            " VALUES (?,?,?,?,?,?,?)",
            (scan_id, ctx["org"], target, status, now,
             now if status in ("done", "failed") else None,
             len(severities)))
        for sev in severities:
            db.execute(
                "INSERT INTO findings (scan_id, tool, rule_id, severity,"
                " message, file, line, col) VALUES (?,?,?,?,?,?,?,?)",
                (scan_id, "semgrep", "rule.x", sev, "m", "a.py", 1, 1))
        db.commit()
    finally:
        db.close()
    return scan_id


# ------------------------------------------------------------ unit: folding

def test_fold_counts_both_vocabularies():
    counts = certmod.fold_counts({"error": 1, "critical": 2, "warning": 3,
                                  "high": 1, "medium": 1, "note": 4,
                                  "low": 1, "info": 1, "bogus": 9})
    assert counts == {"critical": 3, "high": 4, "medium": 1, "low": 6}
    assert not certmod.eligible(counts)
    assert certmod.eligible({"critical": 0, "high": 0, "medium": 5,
                             "low": 5})


# ------------------------------------------------------------ auto issuance

def test_clean_scan_gets_certificate(ctx):
    scan_id = _scan(ctx, severities=["note", "low", "medium"])
    cert = certmod.issue_for_scan(scan_id)
    assert cert is not None
    assert certmod.CERT_NUMBER_RE.match(cert["cert_number"])
    assert cert["status"] == "valid"
    assert cert["scope_type"] == "source_code"
    assert cert["scope_target"] == "acme-app"
    assert cert["findings"] == {"critical": 0, "high": 0,
                                "medium": 1, "low": 2}
    issued = datetime.fromisoformat(cert["issued_at"])
    expires = datetime.fromisoformat(cert["expires_at"])
    assert expires - issued == timedelta(days=90)


def test_issue_is_idempotent_per_scan(ctx):
    scan_id = _scan(ctx)
    first = certmod.issue_for_scan(scan_id)
    second = certmod.issue_for_scan(scan_id)
    assert first["cert_number"] == second["cert_number"]


def test_revoked_certificate_is_not_reminted_for_same_scan(ctx):
    # Regression: issue_for_scan used to ignore revoked rows, so a
    # member calling POST /api/scans/{id}/certificate after an admin
    # revoked the certificate minted a fresh valid number, silently
    # undoing the revocation. The existing (revoked) cert must come
    # back instead; a new certificate requires a new scan.
    scan_id = _scan(ctx)
    cert = certmod.issue_for_scan(scan_id)
    certmod.revoke_certificate(cert["cert_number"])
    again = certmod.issue_for_scan(scan_id)
    assert again["cert_number"] == cert["cert_number"]
    assert again["status"] == "revoked"
    r = client.post(f"/api/scans/{scan_id}/certificate",
                    headers=_h(ctx["member"]))
    assert r.status_code == 200
    assert r.json()["cert_number"] == cert["cert_number"]
    assert r.json()["status"] == "revoked"
    assert r.json()["valid"] is False
    db = get_db()
    try:
        n = db.execute("SELECT COUNT(*) c FROM certificates"
                       " WHERE scan_id=?", (scan_id,)).fetchone()["c"]
    finally:
        db.close()
    assert n == 1


@pytest.mark.parametrize("severities", [["error"], ["critical"],
                                        ["warning"], ["high"],
                                        ["note", "error"]])
def test_dirty_scan_gets_no_certificate(ctx, severities):
    scan_id = _scan(ctx, severities=severities)
    assert certmod.issue_for_scan(scan_id) is None


@pytest.mark.parametrize("status", ["queued", "running", "failed"])
def test_unfinished_or_failed_scan_gets_no_certificate(ctx, status):
    scan_id = _scan(ctx, status=status)
    assert certmod.issue_for_scan(scan_id) is None


def test_missing_scan_raises(ctx):
    with pytest.raises(certmod.CertificateError):
        certmod.issue_for_scan("no-such-scan")


def test_cert_numbers_unique_same_day(ctx):
    numbers = set()
    for _ in range(3):
        cert = certmod.issue_for_scan(_scan(ctx))
        numbers.add(cert["cert_number"])
    assert len(numbers) == 3


# ------------------------------------------------------------ verification

def test_public_verification_no_auth(ctx):
    cert = certmod.issue_for_scan(_scan(ctx, severities=["note"]))
    r = client.get(f"/api/verify/{cert['cert_number']}")
    assert r.status_code == 200
    body = r.json()
    assert body["valid"] is True and body["status"] == "valid"
    assert body["organization"].startswith("CertAutoCo_")
    assert body["findings"]["low"] == 1
    # No sensitive/internal fields leak.
    for leaked in ("org_id", "scan_id", "id", "findings_json"):
        assert leaked not in body


def test_verification_unknown_and_malformed_404(ctx):
    assert client.get("/api/verify/BS-2026-0101-999").status_code == 404
    assert client.get("/api/verify/not-a-cert").status_code == 404
    assert client.get("/verify/BS-2026-0101-999").status_code == 404


def test_expired_certificate_reports_expired(ctx):
    cert = certmod.issue_for_scan(_scan(ctx))
    past = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    db = get_db()
    try:
        db.execute("UPDATE certificates SET expires_at=? WHERE id=?",
                   (past, cert["id"]))
        db.commit()
    finally:
        db.close()
    body = client.get(f"/api/verify/{cert['cert_number']}").json()
    assert body["status"] == "expired" and body["valid"] is False


def test_revocation_flow_and_rbac(ctx):
    cert = certmod.issue_for_scan(_scan(ctx))
    url = f"/api/certificates/{cert['cert_number']}/revoke"
    # Viewer/member cannot revoke; other org's admin cannot either.
    assert client.post(url, headers=_h(ctx["viewer"])).status_code == 403
    assert client.post(url, headers=_h(ctx["member"])).status_code == 403
    assert client.post(url, headers=_h(ctx["o_admin"])).status_code == 404
    r = client.post(url, headers=_h(ctx["admin"]))
    assert r.status_code == 200
    assert r.json()["status"] == "revoked"
    body = client.get(f"/api/verify/{cert['cert_number']}").json()
    assert body["status"] == "revoked" and body["valid"] is False


# ------------------------------------------------------------ HTTP issuance

def test_issue_endpoint_and_eligibility_422(ctx):
    clean = _scan(ctx, severities=["note"])
    r = client.post(f"/api/scans/{clean}/certificate",
                    headers=_h(ctx["member"]))
    assert r.status_code == 200
    assert r.json()["cert_number"].startswith("BS-")

    dirty = _scan(ctx, severities=["error"])
    r = client.post(f"/api/scans/{dirty}/certificate",
                    headers=_h(ctx["member"]))
    assert r.status_code == 422

    failed = _scan(ctx, status="failed")
    r = client.post(f"/api/scans/{failed}/certificate",
                    headers=_h(ctx["member"]))
    assert r.status_code == 422

    # Another org's scan is invisible.
    r = client.post(f"/api/scans/{clean}/certificate",
                    headers=_h(ctx["o_admin"]))
    assert r.status_code == 404
    # No key at all.
    assert client.post(f"/api/scans/{clean}/certificate").status_code == 401


def test_manual_website_certificate_admin_only(ctx):
    payload = {"org_name": "Acme", "scope_type": "website",
               "scope_target": "acme.example",
               "findings": {"critical": 0, "high": 0, "low": 2}}
    assert client.post("/api/certificates", json=payload,
                       headers=_h(ctx["member"])).status_code == 403
    r = client.post("/api/certificates", json=payload,
                    headers=_h(ctx["admin"]))
    assert r.status_code == 200
    body = r.json()
    assert body["scope_type"] == "website" and body["valid"] is True

    dirty = {**payload, "findings": {"high": 1}}
    assert client.post("/api/certificates", json=dirty,
                       headers=_h(ctx["admin"])).status_code == 422
    bad = {**payload, "scope_type": "network"}
    assert client.post("/api/certificates", json=bad,
                       headers=_h(ctx["admin"])).status_code == 400


def test_list_certificates_org_isolation(ctx):
    certmod.issue_for_scan(_scan(ctx))
    mine = client.get("/api/certificates", headers=_h(ctx["viewer"]))
    assert mine.status_code == 200 and len(mine.json()) == 1
    theirs = client.get("/api/certificates", headers=_h(ctx["o_admin"]))
    assert theirs.status_code == 200 and theirs.json() == []


# ------------------------------------------------------------ rendering

def test_certificate_html_and_qr(ctx):
    cert = certmod.issue_for_scan(_scan(ctx, severities=["note"]))
    r = client.get(f"/certificate/{cert['cert_number']}")
    assert r.status_code == 200
    page = r.text
    assert cert["cert_number"] in page
    assert "Founder &amp; Owner – BRAIMSEC" in page
    assert cert["verify_url"] in page
    assert "Methodology" in page
    # segno is a declared dependency: QR must render as inline SVG.
    assert "<svg" in page
    r2 = client.get(f"/verify/{cert['cert_number']}")
    assert r2.status_code == 200 and cert["cert_number"] in r2.text


def test_certificate_meaning_and_tools(ctx):
    """Verify page explains limits; tools match the actual scope."""
    cert = certmod.issue_for_scan(_scan(ctx, severities=["note"]))
    page = client.get(f"/verify/{cert['cert_number']}").text
    assert "What this certificate means" in page
    assert "does not mean the" in page
    assert "completely free of all vulnerabilities" in page
    assert "not" in page and "external accreditation" in page
    assert "لا تعني أن التطبيق خالٍ تماماً" in page
    assert "Semgrep (static analysis)" in page
    assert "gitleaks (secret detection)" in page
    assert "Scan date" in page and "Validity" in page
    pub = client.get(f"/api/verify/{cert['cert_number']}").json()
    assert pub["tools"] and "Semgrep" in pub["tools"][0]
    assert "one specific scan" in pub["meaning"]
    # Website-scope (manual attestation) must not claim a code scan.
    manual = certmod.issue_manual(
        org_id=ctx["org"], org_name="Acme", scope_type="website",
        scope_target="example.com", counts={"low": 1})
    mpage = client.get(f"/verify/{manual['cert_number']}").text
    assert "Owner attestation (manual review)" in mpage
    assert "not an automated code scan" in mpage
