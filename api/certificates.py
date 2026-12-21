"""Automatic security-scan certificates.

A certificate is issued automatically when a scan completes with no
critical/high findings, and can also be issued manually (owner/admin
attestation) for website/API scopes that the code scanner does not cover.
Every certificate carries a unique number (``BS-YYYY-MMDD-NNN``), a public
verification URL and a QR code pointing at it, so any third party can
confirm validity without an account.

Honesty rules (same as the rest of BraimSec):
- never issue for a failed, queued or running scan;
- never issue when critical/high findings exist;
- the findings summary on the certificate is the real stored count;
- expiry is explicit (default 90 days) and verification reports
  valid / expired / revoked truthfully.

Severity mapping: the engines emit error/warning/note (semgrep/gitleaks)
and critical/high/medium/low/info (SCA). Both vocabularies are folded
into critical/high/medium/low here, matching scan_badge.py
(error -> critical, warning -> high, note -> low).
"""
import html
import io
import json
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from database import get_db

ENGINE_VERSION = os.environ.get("BRAIMSEC_CERT_ENGINE",
                                "BraimSec AI Engine v1.0")
DEFAULT_OWNER = os.environ.get("BRAIMSEC_CERT_OWNER", "Mahmoud Al-Khalaf")
DEFAULT_VALIDITY_DAYS = 90
PUBLIC_BASE = os.environ.get("BRAIMSEC_PUBLIC_BASE",
                             "https://api.braimsec.world").rstrip("/")

SCOPES = ("website", "api", "source_code")

# What actually produced a certificate, by scope. Source-code
# certificates come from the automated scan pipeline; website/API
# certificates are an owner attestation, not an automated code scan,
# and must say so.
TOOLS_BY_SCOPE = {
    "source_code": ["Semgrep (static analysis)",
                    "gitleaks (secret detection)",
                    "OSV SCA (dependency audit)"],
    "website": ["Owner attestation (manual review) — "
                "not an automated code scan"],
    "api": ["Owner attestation (manual review) — "
            "not an automated code scan"],
}

MEANING_EN = (
    "This certificate reflects the result of one specific scan of "
    "the scope above, at the scan date shown. It does not mean the "
    "application is completely free of all vulnerabilities: new "
    "code, new dependencies and newly disclosed flaws can change "
    "the picture, which is why the certificate expires and a "
    "re-scan is due. Issued by BraimSec — a scan certificate, not "
    "external accreditation or government registration.")
MEANING_AR = (
    "تعكس هذه الشهادة نتيجة فحص محدد للنطاق المذكور أعلاه وفي "
    "تاريخ الفحص المعروض، ولا تعني أن التطبيق خالٍ تماماً من "
    "جميع الثغرات: الكود الجديد والتبعيات الجديدة والثغرات "
    "المكتشفة لاحقاً قد تغيّر الصورة، ولهذا تنتهي صلاحية "
    "الشهادة ويلزم إعادة الفحص. الشهادة صادرة عن BraimSec — "
    "شهادة فحص، لا اعتماد خارجي ولا تسجيل حكومي.")


def tools_for(cert: dict) -> list:
    return TOOLS_BY_SCOPE.get(cert.get("scope_type"), [])

_SEVERITY_FOLD = {
    "error": "critical", "critical": "critical",
    "warning": "high", "high": "high",
    "medium": "medium",
    "note": "low", "low": "low", "info": "low",
}

CERT_NUMBER_RE = re.compile(r"^BS-\d{4}-\d{4}-\d{3,}$")


class CertificateError(Exception):
    """Issuance refused (scan not eligible, bad input, ...)."""


def _now() -> datetime:
    return datetime.now(timezone.utc)


def fold_counts(raw: dict) -> dict:
    """Fold engine severities into critical/high/medium/low counts."""
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    for sev, n in (raw or {}).items():
        folded = _SEVERITY_FOLD.get(str(sev).lower())
        if folded:
            counts[folded] += int(n)
    return counts


def eligible(counts: dict) -> bool:
    """A certificate requires zero critical and zero high findings."""
    return counts.get("critical", 0) == 0 and counts.get("high", 0) == 0


def _next_cert_number(db, when: datetime) -> str:
    prefix = when.strftime("BS-%Y-%m%d-")
    row = db.execute(
        "SELECT COUNT(*) c FROM certificates WHERE cert_number LIKE ?",
        (prefix + "%",)).fetchone()
    return f"{prefix}{int(row['c']) + 1:03d}"


def _insert(db, *, org_id, org_name, owner_name, scope_type, scope_target,
            scan_id, scan_date, counts, validity_days, when=None):
    when = when or _now()
    if scope_type not in SCOPES:
        raise CertificateError(f"scope_type: one of {SCOPES}")
    if not eligible(counts):
        raise CertificateError(
            "certificate refused: critical/high findings present "
            f"({counts.get('critical', 0)} critical, "
            f"{counts.get('high', 0)} high)")
    expires = when + timedelta(days=int(validity_days))
    # Retry on the (rare) same-day sequence race: UNIQUE(cert_number)
    # is the arbiter, the count is only a starting guess.
    for _ in range(20):
        cert_number = _next_cert_number(db, when)
        try:
            db.execute(
                "INSERT INTO certificates (cert_number, org_id, org_name,"
                " owner_name, scope_type, scope_target, scan_id, scan_date,"
                " issued_at, expires_at, engine_version, findings_json,"
                " status, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'valid', ?)",
                (cert_number, org_id, org_name, owner_name, scope_type,
                 scope_target, scan_id, scan_date, when.isoformat(),
                 expires.isoformat(), ENGINE_VERSION,
                 json.dumps(counts, sort_keys=True), when.isoformat()))
            db.commit()
            return get_certificate(cert_number, db=db)
        except sqlite3.IntegrityError:
            db.rollback()
            continue
    raise CertificateError("could not allocate a unique certificate number")


def issue_for_scan(scan_id: str, db=None, owner_name: str | None = None,
                   validity_days: int = DEFAULT_VALIDITY_DAYS):
    """Issue (or return the existing) certificate for a completed scan.

    Returns the certificate dict, or None when the scan is not eligible
    (not done, or critical/high findings). Idempotent per scan: a
    redelivered completion hook returns the already-issued certificate
    instead of minting a second one. That includes a revoked/expired
    certificate — re-issuing for the same scan would silently undo a
    revocation (a member could mint a fresh valid number after an
    admin revoked the old one); a new certificate needs a new scan.
    Raises CertificateError only for a missing scan.
    """
    own = db is None
    db = db or get_db()
    try:
        existing = db.execute(
            "SELECT * FROM certificates WHERE scan_id=?"
            " ORDER BY id DESC LIMIT 1", (scan_id,)).fetchone()
        if existing:
            return _row_to_dict(existing)
        scan = db.execute(
            "SELECT s.id, s.org_id, s.target_name, s.status, s.finished_at,"
            " o.name AS org_name FROM scans s"
            " LEFT JOIN organizations o ON o.id = s.org_id WHERE s.id=?",
            (scan_id,)).fetchone()
        if scan is None:
            raise CertificateError("scan not found")
        if scan["status"] != "done":
            return None
        raw = {r["severity"]: r["c"] for r in db.execute(
            "SELECT severity, COUNT(*) c FROM findings WHERE scan_id=?"
            " GROUP BY severity", (scan_id,))}
        counts = fold_counts(raw)
        if not eligible(counts):
            return None
        return _insert(
            db, org_id=scan["org_id"],
            org_name=scan["org_name"] or scan["org_id"] or "",
            owner_name=owner_name or DEFAULT_OWNER,
            scope_type="source_code", scope_target=scan["target_name"],
            scan_id=scan_id,
            scan_date=scan["finished_at"] or _now().isoformat(),
            counts=counts, validity_days=validity_days)
    finally:
        if own:
            db.close()


def issue_manual(*, org_id, org_name, scope_type, scope_target, counts,
                 owner_name=None, scan_date=None,
                 validity_days=DEFAULT_VALIDITY_DAYS, db=None):
    """Issue a certificate from an owner/admin attestation (website/API).

    ``counts`` is the folded findings summary the issuer attests to;
    the same no-critical/high rule applies.
    """
    own = db is None
    db = db or get_db()
    try:
        folded = fold_counts(counts)
        return _insert(
            db, org_id=org_id, org_name=org_name,
            owner_name=owner_name or DEFAULT_OWNER,
            scope_type=scope_type, scope_target=scope_target,
            scan_id=None, scan_date=scan_date or _now().isoformat(),
            counts=folded, validity_days=validity_days)
    finally:
        if own:
            db.close()


def _effective_status(row: dict, when: datetime | None = None) -> str:
    if row["status"] == "revoked":
        return "revoked"
    when = when or _now()
    try:
        expires = datetime.fromisoformat(row["expires_at"])
    except (TypeError, ValueError):
        return row["status"]
    if expires.tzinfo is None:
        expires = expires.replace(tzinfo=timezone.utc)
    return "expired" if when > expires else "valid"


def _row_to_dict(row) -> dict:
    d = dict(row)
    try:
        d["findings"] = json.loads(d.pop("findings_json") or "{}")
    except json.JSONDecodeError:
        d["findings"] = {}
    d["status"] = _effective_status(d)
    d["verify_url"] = f"{PUBLIC_BASE}/verify/{d['cert_number']}"
    d["certificate_url"] = f"{PUBLIC_BASE}/certificate/{d['cert_number']}"
    return d


def get_certificate(cert_number: str, db=None):
    """Fetch one certificate by exact number, or None."""
    if not CERT_NUMBER_RE.match(cert_number or ""):
        return None
    own = db is None
    db = db or get_db()
    try:
        row = db.execute("SELECT * FROM certificates WHERE cert_number=?",
                         (cert_number,)).fetchone()
        return _row_to_dict(row) if row else None
    finally:
        if own:
            db.close()


def list_certificates(org_id: str, db=None) -> list:
    own = db is None
    db = db or get_db()
    try:
        rows = db.execute(
            "SELECT * FROM certificates WHERE org_id=?"
            " ORDER BY id DESC LIMIT 200", (org_id,)).fetchall()
        return [_row_to_dict(r) for r in rows]
    finally:
        if own:
            db.close()


def revoke_certificate(cert_number: str, db=None):
    """Revoke by exact number. Returns the updated dict or None."""
    own = db is None
    db = db or get_db()
    try:
        cur = db.execute(
            "UPDATE certificates SET status='revoked', revoked_at=?"
            " WHERE cert_number=? AND status != 'revoked'",
            (_now().isoformat(), cert_number))
        db.commit()
        if cur.rowcount == 0:
            # Unknown number, or already revoked: report current state.
            return get_certificate(cert_number, db=db)
        return get_certificate(cert_number, db=db)
    finally:
        if own:
            db.close()


def public_view(cert: dict) -> dict:
    """What the unauthenticated verification endpoint may expose.

    Identity, scope, dates, engine and aggregate counts only — never
    org ids, scan ids, file names or finding details.
    """
    return {
        "cert_number": cert["cert_number"],
        "valid": cert["status"] == "valid",
        "status": cert["status"],
        "organization": cert["org_name"],
        "owner": cert["owner_name"],
        "scope_type": cert["scope_type"],
        "scope_target": cert["scope_target"],
        "scan_date": cert["scan_date"],
        "issued_at": cert["issued_at"],
        "expires_at": cert["expires_at"],
        "engine_version": cert["engine_version"],
        "tools": tools_for(cert),
        "meaning": MEANING_EN,
        "findings": cert["findings"],
        "verify_url": cert["verify_url"],
        "certificate_url": cert["certificate_url"],
    }


def qr_svg(url: str) -> str:
    """QR code as inline SVG via segno (pure Python, light).

    Graceful fallback: if segno is not installed yet (code copied to a
    server before the image rebuild), return an empty string and the
    page shows the verification URL as text instead of breaking.
    """
    try:
        import segno
    except ImportError:
        return ""
    buf = io.BytesIO()
    segno.make(url, error="m").save(buf, kind="svg", scale=4,
                                    dark="#0b1220", light="#ffffff",
                                    border=2)
    svg = buf.getvalue().decode("utf-8")
    # Strip the XML prolog so the SVG can sit inline in HTML.
    return svg[svg.find("<svg"):]


def _fmt_date(iso: str) -> str:
    try:
        return datetime.fromisoformat(iso).strftime("%d %B %Y")
    except (TypeError, ValueError):
        return html.escape(str(iso or ""))


def render_certificate_html(cert: dict) -> str:
    """The certificate document (visual identity of the prototype:
    dark navy, cyan shield, clear info rows, QR, signature line)."""
    e = html.escape
    f = cert["findings"]
    status = cert["status"]
    banner = {"valid": "✅ Valid", "expired": "⌛ Expired",
              "revoked": "❌ Revoked"}.get(status, status)
    qr = qr_svg(cert["verify_url"])
    qr_block = (f'<div class="qr">{qr}</div>' if qr else "")
    rows = [
        ("Certificate No", cert["cert_number"]),
        ("Status", banner),
        ("Organization", cert["org_name"]),
        ("Owner", cert["owner_name"]),
        ("Scope", f"{cert['scope_type']} — {cert['scope_target']}"),
        ("Scan date", _fmt_date(cert["scan_date"])),
        ("Issue date", _fmt_date(cert["issued_at"])),
        ("Validity", f"Until {_fmt_date(cert['expires_at'])}"
                     " (re-scan due)"),
        ("Certificate engine", cert["engine_version"]),
        ("Tools used", "; ".join(tools_for(cert))),
        ("Findings summary",
         f"{f.get('critical', 0)} critical · {f.get('high', 0)} high · "
         f"{f.get('medium', 0)} medium · {f.get('low', 0)} low"),
        ("Methodology",
         "Automated static analysis (Semgrep), secret detection "
         "(gitleaks) and dependency audit (OSV SCA) for source-code "
         "scope; owner attestation for website/API scope. "
         "Certificate issued only with zero critical/high findings."),
    ]
    rows_html = "".join(
        f'<div class="row"><span>{e(k)}</span><b>{e(str(v))}</b></div>'
        for k, v in rows)
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BraimSec Security Certificate {e(cert['cert_number'])}</title>
<style>
body{{font-family:Georgia,serif;background:#0b1220;color:#e8eef7;
display:flex;justify-content:center;padding:30px;margin:0}}
.cert{{max-width:800px;width:100%;background:#101a2e;
border:3px double #22d3ee;border-radius:16px;padding:40px;text-align:center}}
h1{{color:#22d3ee;letter-spacing:2px;margin:0}}
.row{{display:flex;justify-content:space-between;gap:16px;
border-bottom:1px solid #26405e;padding:8px 0;text-align:left}}
.qr svg{{width:160px;height:160px;background:#fff;border-radius:8px}}
a{{color:#22d3ee;word-break:break-all}}
.sig{{margin-top:30px;font-style:italic}}
.meaning{{text-align:left;border:1px solid #26405e;border-radius:10px;
padding:14px 18px;margin:20px 0;line-height:1.7}}
.meaning h3{{margin:0 0 8px;color:#22d3ee;font-size:16px}}
@media(max-width:560px){{body{{padding:14px}}.cert{{padding:22px 16px}}
.row{{flex-direction:column;gap:2px}}}}
</style></head>
<body><div class="cert"><div style="font-size:48px">🛡️</div>
<h1>BRAIMSEC</h1><h2>Security Scan Certificate</h2>
{rows_html}
<div class="meaning"><h3>What this certificate means</h3>
<p>{e(MEANING_EN)}</p>
<p dir="rtl" lang="ar">{e(MEANING_AR)}</p></div>
{qr_block}
<p>Verify: <a href="{e(cert['verify_url'])}">{e(cert['verify_url'])}</a></p>
<p class="sig">{e(cert['owner_name'])}<br>Founder &amp; Owner – BRAIMSEC</p>
</div></body></html>"""
