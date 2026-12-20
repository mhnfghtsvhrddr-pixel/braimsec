"""Owner dashboard password login (api/dashboard_auth.py).

Separate from the analytics dashboard password (api/analytics.py):
this password opens the MAIN dashboard (https://api.braimsec.world/,
including the security tab) for the platform owner, who may not have
an API key at hand. Same proven pattern as analytics:

  - password stored only as a salted scrypt hash
  - one-time setup tokens stored as SHA-256 hashes, 30 min TTL,
    consumed on use; resetting an existing password additionally
    requires the platform master key
  - session tokens stored as SHA-256 hashes, 8 h TTL
  - setting a password revokes every existing dashboard session

Scope is enforced in main.api_key_gate, not here: a dashboard
session is READ-ONLY (GET) for the owner organization on an explicit
allow-list of dashboard read paths. Every write (create/revoke keys,
billing, scans, deletes, ...) still requires a real API key.
Plaintext secrets are never stored or logged.
"""
import base64
import hashlib
import secrets
from datetime import datetime, timedelta, timezone

from database import get_db

SETUP_TTL = timedelta(minutes=30)
SESSION_TTL = timedelta(hours=8)
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 128
_SCRYPT = {"n": 16384, "r": 8, "p": 1, "dklen": 32}

# Read-only allow-list for dashboard sessions (main.api_key_gate).
# Exact paths plus prefixes (prefix entries end with "/"). Deliberately
# excluded: /api/keys (key management), /api/analytics/* (separate
# password), and every non-GET method.
READ_EXACT = frozenset({
    "/api/security/overview",
    "/api/security/findings",
    "/api/ai/status",
    "/api/upload-limits",
    "/api/dependency-alerts",
    "/api/scans",
    "/api/trends",
    "/api/projects",
    "/api/schedules",
    "/api/vcs/repos",
    "/api/vcs/connections",  # link status only; writes need a key
    "/api/notifications",
    "/api/cert-domains",
    "/api/uptime-targets",
    "/api/status-pages",
    "/api/incidents",
    "/api/maintenance",
    "/api/uptime-digest/config",
    "/api/uptime-digest/preview",
    "/api/alert-emails",
    "/api/telegram-chats",
    "/api/slack-webhooks",
    "/api/teams-webhooks",
    "/api/webhook-signing",
    "/api/team",
    "/api/team/members",
    "/api/certificates",
    "/api/audit-log",
    "/api/audit-log/export.csv",
    "/api/audit-log/archives",
    "/api/report-schedules",
    "/api/trial/leads",
    "/api/trial/leads.csv",
    "/api/trial/stats",
    "/api/trial/email-preview",
    "/api/me",
    "/api/subscription",
    "/api/invoices",
    "/api/usage",
})
READ_PREFIXES = (
    "/api/scans/",          # detail, results(.csv), diff, sarif, report.pdf
    "/api/schedules/",
    "/api/vcs/repos/",
    "/api/incidents/",
    "/api/maintenance/",
    "/api/invoices/",
    "/api/findings/",       # taint-flow / triage reads (GET only at gate)
    "/api/audit-log/archives/",
    "/api/report-schedules/",
)


def read_allowed(method: str, path: str) -> bool:
    """True only for GET on the dashboard read allow-list."""
    if method != "GET":
        return False
    if path in READ_EXACT:
        return True
    return any(path.startswith(p) for p in READ_PREFIXES)


class AuthError(ValueError):
    """Dashboard auth failure; `status` maps to the HTTP response."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt${n}${r}${p}${salt}${dk}".format(
        salt=base64.b64encode(salt).decode(),
        dk=base64.b64encode(dk).decode(), **_SCRYPT)


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = base64.b64decode(salt_b64)
        expected = base64.b64decode(dk_b64)
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                            n=int(n), r=int(r), p=int(p),
                            dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return secrets.compare_digest(dk, expected)


def _token_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def password_is_set() -> bool:
    db = get_db()
    try:
        return db.execute(
            "SELECT 1 FROM dashboard_auth WHERE id=1").fetchone() is not None
    finally:
        db.close()


def create_setup_token(now: datetime | None = None) -> str:
    """Mint a one-time setup token (raw value returned once, hash stored).

    Any previous unused setup tokens are invalidated.
    """
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    raw = secrets.token_urlsafe(32)
    db = get_db()
    try:
        db.execute("DELETE FROM dashboard_setup_tokens WHERE used_at IS NULL")
        db.execute(
            "INSERT INTO dashboard_setup_tokens"
            " (token_hash, expires_at, used_at, created_at)"
            " VALUES (?,?,NULL,?)",
            (_token_hash(raw), (now + SETUP_TTL).isoformat(),
             now.isoformat()))
        db.commit()
    finally:
        db.close()
    return raw


def setup_password(token: str, password: str, master_ok: bool = False,
                   now: datetime | None = None) -> None:
    """Set the dashboard password via a valid one-time setup token.

    If a password already exists, resetting requires the master key
    (`master_ok`) in addition to the token. On success the token is
    consumed and all existing dashboard sessions are revoked.
    """
    if not isinstance(password, str) or not (
            MIN_PASSWORD_LEN <= len(password) <= MAX_PASSWORD_LEN):
        raise AuthError(
            f"كلمة السر لازم تكون {MIN_PASSWORD_LEN} أحرف على الأقل")
    if not isinstance(token, str) or not token:
        raise AuthError("رابط الإعداد غير صالح", status=401)
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    db = get_db()
    try:
        row = db.execute(
            "SELECT expires_at, used_at FROM dashboard_setup_tokens"
            " WHERE token_hash=?", (_token_hash(token),)).fetchone()
        if row is None or row["used_at"] is not None:
            raise AuthError("رابط الإعداد غير صالح أو مستعمل", status=401)
        if datetime.fromisoformat(row["expires_at"]) <= now:
            raise AuthError("رابط الإعداد انتهت صلاحيته", status=401)
        already = db.execute(
            "SELECT 1 FROM dashboard_auth WHERE id=1").fetchone()
        if already is not None and not master_ok:
            raise AuthError(
                "كلمة السر مضبوطة أصلاً؛ إعادة الضبط بدها مفتاح المالك",
                status=409)
        db.execute(
            "INSERT INTO dashboard_auth (id, password_hash, updated_at)"
            " VALUES (1,?,?)"
            " ON CONFLICT(id) DO UPDATE SET password_hash=excluded.password_hash,"
            " updated_at=excluded.updated_at",
            (_hash_password(password), now.isoformat()))
        db.execute(
            "UPDATE dashboard_setup_tokens SET used_at=?"
            " WHERE token_hash=?", (now.isoformat(), _token_hash(token)))
        db.execute("DELETE FROM dashboard_sessions")
        db.commit()
    finally:
        db.close()


def login(password: str, now: datetime | None = None) -> str | None:
    """Verify the dashboard password; return a raw session token or None."""
    if not isinstance(password, str) or not password:
        return None
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    db = get_db()
    try:
        row = db.execute(
            "SELECT password_hash FROM dashboard_auth WHERE id=1").fetchone()
        if row is None or not _verify_password(password,
                                               row["password_hash"]):
            return None
        raw = secrets.token_urlsafe(32)
        db.execute("DELETE FROM dashboard_sessions WHERE expires_at<=?",
                   (now.isoformat(),))
        db.execute(
            "INSERT INTO dashboard_sessions"
            " (token_hash, expires_at, created_at) VALUES (?,?,?)",
            (_token_hash(raw), (now + SESSION_TTL).isoformat(),
             now.isoformat()))
        db.commit()
        return raw
    finally:
        db.close()


def verify_session(raw: str, now: datetime | None = None) -> bool:
    if not isinstance(raw, str) or not raw:
        return False
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    db = get_db()
    try:
        row = db.execute(
            "SELECT expires_at FROM dashboard_sessions WHERE token_hash=?",
            (_token_hash(raw),)).fetchone()
        return bool(row) and datetime.fromisoformat(
            row["expires_at"]) > now
    finally:
        db.close()


def revoke_session(raw: str) -> bool:
    """Log out one dashboard session. Returns True if one was removed."""
    if not isinstance(raw, str) or not raw:
        return False
    db = get_db()
    try:
        cur = db.execute(
            "DELETE FROM dashboard_sessions WHERE token_hash=?",
            (_token_hash(raw),))
        db.commit()
        return cur.rowcount > 0
    finally:
        db.close()


def setup_html() -> str:
    """One-time password setup page; token read from the query string
    by JS and POSTed to /api/dashboard/setup on this same origin."""
    return """<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>إعداد كلمة سر لوحة BraimSec</title>
<style>
body{font-family:system-ui,sans-serif;background:#0a0e14;color:#eef2f7;
margin:0;padding:24px 16px}
main{max-width:520px;margin:0 auto}
.card{background:#11161f;border:1px solid #2a3446;border-radius:14px;
padding:20px}
input{width:100%;box-sizing:border-box;padding:12px;border-radius:8px;
border:1px solid #2a3446;background:#0a0e14;color:#eef2f7;font-size:16px;
margin-bottom:12px}
button{width:100%;padding:13px;border:0;border-radius:8px;
background:#22d3ee;color:#04222b;font-weight:700;font-size:16px;
cursor:pointer}
#msg{min-height:22px;margin-top:12px}
.muted{color:#8b98ab;font-size:14px;line-height:1.7}
a{color:#22d3ee}
</style></head><body><main>
<h1>إعداد كلمة سر اللوحة</h1>
<div class="card">
<p class="muted">اختر كلمة سر سهلة عليك تحفظها (8 أحرف على الأقل)،
هي بس للوحة الرئيسية وتبويب الأمن، وبتفتح القراءة فقط.
هالرابط بيشتغل مرة وحدة وبينتهي بعد 30 دقيقة.</p>
<input id="pw1" type="password" autocomplete="new-password"
  placeholder="كلمة السر الجديدة">
<input id="pw2" type="password" autocomplete="new-password"
  placeholder="عيد كلمة السر">
<button id="save">احفظ كلمة السر</button>
<div id="msg"></div>
</div>
<script>
"use strict";
var token = new URLSearchParams(location.search).get("token") || "";
var msg = document.getElementById("msg");
document.getElementById("save").addEventListener("click", function(){
  var a = document.getElementById("pw1").value;
  var b = document.getElementById("pw2").value;
  if (a.length < 8){ msg.textContent = "كلمة السر قصيرة، 8 أحرف على الأقل."; return; }
  if (a !== b){ msg.textContent = "الكلمتين مو متطابقين، عيدهن."; return; }
  msg.textContent = "عم نحفظ…";
  fetch("/api/dashboard/setup", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({token: token, password: a})})
  .then(function(res){
    return res.json().catch(function(){ return {}; })
      .then(function(d){ return {ok: res.ok, d: d}; });
  })
  .then(function(r){
    if (r.ok){
      msg.innerHTML = "تم ✅ صارت كلمة السر جاهزة. " +
        '<a href="/">افتح اللوحة وادخل بها من خانة كلمة السر فوق</a>';
    } else {
      msg.textContent = (r.d && r.d.detail) ||
        "الرابط غير صالح أو انتهى، اطلب رابط جديد.";
    }
  })
  .catch(function(){ msg.textContent = "صار خطأ، جرّب مرة تانية."; });
});
</script>
</main></body></html>"""
