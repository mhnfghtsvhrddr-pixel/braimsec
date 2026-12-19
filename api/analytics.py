"""First-party, privacy-light website analytics (api/analytics.py).

What is stored per event — and nothing else:
  - timestamp (server-side, UTC)
  - event name from a fixed allow-list
  - page path (no query string, no fragment)
  - referrer *domain* only (never the full referring URL)
  - a random visitor id the browser keeps in localStorage
    (not derived from IP, user agent, or any fingerprint)
  - coarse device class: "mobile" or "desktop"

No IP address, no user agent, no form/input contents (the repo URL a
visitor types into the hero scan box is never sent here), and no
advertising cookies. The summary is owner-only (master key).
"""
import re
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo

from database import get_db

EVENTS = (
    "pageview",
    "scan_submit",
    "pricing_click",
    "trial_click",
    "whatsapp_click",
    "news_click",
    "docs_click",
    # Trial funnel (step started/completed/failed/cancelled + retry).
    # Event name + path only — never the repo URL or email typed.
    "trial_step_start",
    "trial_step_complete",
    "trial_step_fail",
    "trial_cancel",
    "trial_retry",
)
DEVICES = ("mobile", "desktop")
_FIELDS = {"event", "path", "referrer_domain", "visitor_id", "device"}

_PATH_RE = re.compile(r"^/[A-Za-z0-9/_.\-]{0,199}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,100}$)[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?"
    r"(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$")
_VISITOR_RE = re.compile(r"^[A-Za-z0-9\-_]{8,64}$")

MAX_BODY_BYTES = 2048
# "Today" on the dashboard is Mahmoud's day, not UTC's.
LOCAL_TZ = ZoneInfo("Asia/Beirut")


class AnalyticsError(ValueError):
    """Invalid tracking payload (maps to HTTP 400)."""


def validate_event(body) -> dict:
    """Strictly validate one tracking payload; return the row to store.

    Unknown fields are rejected outright so input contents can never
    sneak into storage through a future client bug.
    """
    if not isinstance(body, dict):
        raise AnalyticsError("body must be a JSON object")
    unknown = set(body) - _FIELDS
    if unknown:
        raise AnalyticsError(f"unknown field(s): {sorted(unknown)}")

    event = body.get("event")
    if event not in EVENTS:
        raise AnalyticsError(f"event: one of {EVENTS}")

    path = body.get("path")
    if not isinstance(path, str) or not _PATH_RE.match(path):
        raise AnalyticsError("path: site path starting with '/', <=200 chars")

    referrer = body.get("referrer_domain") or ""
    if not isinstance(referrer, str):
        raise AnalyticsError("referrer_domain must be a string")
    referrer = referrer.strip().lower()
    if referrer and not _DOMAIN_RE.match(referrer):
        raise AnalyticsError("referrer_domain: bare domain or empty")

    visitor = body.get("visitor_id")
    if not isinstance(visitor, str) or not _VISITOR_RE.match(visitor):
        raise AnalyticsError("visitor_id: 8-64 chars [A-Za-z0-9_-]")

    device = body.get("device")
    if device not in DEVICES:
        raise AnalyticsError(f"device: one of {DEVICES}")

    return {"event": event, "path": path, "referrer_domain": referrer,
            "visitor_id": visitor, "device": device}


def record_event(row: dict, when: datetime | None = None) -> None:
    """Insert one validated event. Timestamp is always server-side."""
    ts = (when or datetime.now(timezone.utc)).astimezone(timezone.utc)
    db = get_db()
    try:
        db.execute(
            "INSERT INTO analytics_events"
            " (created_at, event, path, referrer_domain, visitor_id, device)"
            " VALUES (?,?,?,?,?,?)",
            (ts.isoformat(), row["event"], row["path"],
             row["referrer_domain"], row["visitor_id"], row["device"]))
        db.commit()
    finally:
        db.close()


def summary(now: datetime | None = None) -> dict:
    """Dashboard numbers: visitors/pageviews today, 7d, 30d + detail."""
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    local_now = now.astimezone(LOCAL_TZ)
    today_start = local_now.replace(hour=0, minute=0, second=0,
                                    microsecond=0).astimezone(timezone.utc)
    windows = {
        "today": today_start,
        "last_7_days": now - timedelta(days=7),
        "last_30_days": now - timedelta(days=30),
    }
    db = get_db()
    try:
        out: dict = {"generated_at": now.isoformat()}
        for name, start in windows.items():
            row = db.execute(
                "SELECT COUNT(DISTINCT visitor_id) AS visitors,"
                " SUM(CASE WHEN event='pageview' THEN 1 ELSE 0 END)"
                "   AS pageviews,"
                " COUNT(*) AS events"
                " FROM analytics_events WHERE created_at >= ?",
                (start.isoformat(),)).fetchone()
            out[name] = {"visitors": row["visitors"] or 0,
                         "pageviews": row["pageviews"] or 0,
                         "events": row["events"] or 0}
        since30 = windows["last_30_days"].isoformat()
        out["top_pages"] = [
            {"path": r["path"], "pageviews": r["c"]}
            for r in db.execute(
                "SELECT path, COUNT(*) AS c FROM analytics_events"
                " WHERE event='pageview' AND created_at >= ?"
                " GROUP BY path ORDER BY c DESC, path LIMIT 10",
                (since30,))]
        out["events_breakdown"] = [
            {"event": r["event"], "count": r["c"]}
            for r in db.execute(
                "SELECT event, COUNT(*) AS c FROM analytics_events"
                " WHERE created_at >= ?"
                " GROUP BY event ORDER BY c DESC, event", (since30,))]
        out["top_referrers"] = [
            {"domain": r["referrer_domain"], "count": r["c"]}
            for r in db.execute(
                "SELECT referrer_domain, COUNT(*) AS c"
                " FROM analytics_events"
                " WHERE referrer_domain != '' AND created_at >= ?"
                " GROUP BY referrer_domain ORDER BY c DESC,"
                " referrer_domain LIMIT 10", (since30,))]
        out["devices"] = [
            {"device": r["device"], "visitors": r["c"]}
            for r in db.execute(
                "SELECT device, COUNT(DISTINCT visitor_id) AS c"
                " FROM analytics_events WHERE created_at >= ?"
                " GROUP BY device ORDER BY c DESC", (since30,))]
        out["recent"] = [
            {"at": r["created_at"], "event": r["event"], "path": r["path"],
             "device": r["device"], "referrer_domain": r["referrer_domain"]}
            for r in db.execute(
                "SELECT created_at, event, path, device, referrer_domain"
                " FROM analytics_events ORDER BY id DESC LIMIT 50")]
        return out
    finally:
        db.close()

# ---------------------------------------------------------------------------
# Dashboard-only password login.
#
# The owner sets an easy password for the dashboard alone (never the
# master key). Stored: salted scrypt hash of the password, SHA-256
# hashes of one-time setup tokens (30 min) and of short-lived session
# tokens (8 h). Plaintext secrets are never stored or logged.
# ---------------------------------------------------------------------------
import base64 as _base64
import hashlib as _hashlib
import secrets as _secrets

SETUP_TTL = timedelta(minutes=30)
SESSION_TTL = timedelta(hours=8)
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 128
_SCRYPT = {"n": 16384, "r": 8, "p": 1, "dklen": 32}


class AuthError(ValueError):
    """Dashboard auth failure; `status` maps to the HTTP response."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _hash_password(password: str) -> str:
    salt = _secrets.token_bytes(16)
    dk = _hashlib.scrypt(password.encode("utf-8"), salt=salt, **_SCRYPT)
    return "scrypt${n}${r}${p}${salt}${dk}".format(
        salt=_base64.b64encode(salt).decode(),
        dk=_base64.b64encode(dk).decode(), **_SCRYPT)


def _verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt_b64, dk_b64 = stored.split("$")
        if scheme != "scrypt":
            return False
        salt = _base64.b64decode(salt_b64)
        expected = _base64.b64decode(dk_b64)
        dk = _hashlib.scrypt(password.encode("utf-8"), salt=salt,
                             n=int(n), r=int(r), p=int(p),
                             dklen=len(expected))
    except (ValueError, TypeError):
        return False
    return _secrets.compare_digest(dk, expected)


def _token_hash(raw: str) -> str:
    return _hashlib.sha256(raw.encode("utf-8")).hexdigest()


def password_is_set() -> bool:
    db = get_db()
    try:
        return db.execute(
            "SELECT 1 FROM analytics_auth WHERE id=1").fetchone() is not None
    finally:
        db.close()


def create_setup_token(now: datetime | None = None) -> str:
    """Mint a one-time setup token (raw value returned once, hash stored).

    Any previous unused setup tokens are invalidated.
    """
    now = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    raw = _secrets.token_urlsafe(32)
    db = get_db()
    try:
        db.execute("DELETE FROM analytics_setup_tokens WHERE used_at IS NULL")
        db.execute(
            "INSERT INTO analytics_setup_tokens"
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
            "SELECT expires_at, used_at FROM analytics_setup_tokens"
            " WHERE token_hash=?", (_token_hash(token),)).fetchone()
        if row is None or row["used_at"] is not None:
            raise AuthError("رابط الإعداد غير صالح أو مستعمل", status=401)
        if datetime.fromisoformat(row["expires_at"]) <= now:
            raise AuthError("رابط الإعداد انتهت صلاحيته", status=401)
        already = db.execute(
            "SELECT 1 FROM analytics_auth WHERE id=1").fetchone()
        if already is not None and not master_ok:
            raise AuthError(
                "كلمة السر مضبوطة أصلاً؛ إعادة الضبط بدها مفتاح المالك",
                status=409)
        db.execute(
            "INSERT INTO analytics_auth (id, password_hash, updated_at)"
            " VALUES (1,?,?)"
            " ON CONFLICT(id) DO UPDATE SET password_hash=excluded.password_hash,"
            " updated_at=excluded.updated_at",
            (_hash_password(password), now.isoformat()))
        db.execute(
            "UPDATE analytics_setup_tokens SET used_at=?"
            " WHERE token_hash=?", (now.isoformat(), _token_hash(token)))
        db.execute("DELETE FROM analytics_sessions")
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
            "SELECT password_hash FROM analytics_auth WHERE id=1").fetchone()
        if row is None or not _verify_password(password,
                                               row["password_hash"]):
            return None
        raw = _secrets.token_urlsafe(32)
        db.execute("DELETE FROM analytics_sessions WHERE expires_at<=?",
                   (now.isoformat(),))
        db.execute(
            "INSERT INTO analytics_sessions"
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
            "SELECT expires_at FROM analytics_sessions WHERE token_hash=?",
            (_token_hash(raw),)).fetchone()
        return bool(row) and datetime.fromisoformat(
            row["expires_at"]) > now
    finally:
        db.close()


def setup_html() -> str:
    """One-time password setup page; token read from the query string
    by JS and POSTed to /api/analytics/setup on this same origin."""
    return """<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<meta name="referrer" content="no-referrer">
<title>إعداد كلمة سر لوحة BraimSec</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b1020;color:#e6e9f5;
margin:0;padding:24px 16px}
main{max-width:520px;margin:0 auto}
.card{background:#121833;border:1px solid #2a3358;border-radius:14px;
padding:20px}
input{width:100%;box-sizing:border-box;padding:12px;border-radius:8px;
border:1px solid #2a3358;background:#0b1020;color:#e6e9f5;font-size:16px;
margin-bottom:12px}
button{width:100%;padding:13px;border:0;border-radius:8px;
background:#4f6df5;color:#fff;font-size:16px;cursor:pointer}
#msg{min-height:22px;margin-top:12px}
.muted{color:#9aa3c7;font-size:14px;line-height:1.7}
a{color:#8fb0ff}
</style></head><body><main>
<h1>إعداد كلمة سر اللوحة</h1>
<div class="card">
<p class="muted">اختر كلمة سر سهلة عليك تحفظها (8 أحرف على الأقل)،
هي بس للوحة الزوار. هالرابط بيشتغل مرة وحدة وبينتهي بعد 30 دقيقة.</p>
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
  fetch("/api/analytics/setup", {method: "POST",
    headers: {"Content-Type": "application/json"},
    body: JSON.stringify({token: token, password: a})})
  .then(function(res){
    return res.json().catch(function(){ return {}; })
      .then(function(d){ return {ok: res.ok, d: d}; });
  })
  .then(function(r){
    if (r.ok){
      msg.innerHTML = "تم ✅ صارت كلمة السر جاهزة. " +
        '<a href="/analytics">افتح اللوحة وادخل بها</a>';
    } else {
      msg.textContent = (r.d && r.d.detail) ||
        "الرابط غير صالح أو انتهى، اطلب رابط جديد.";
    }
  })
  .catch(function(){ msg.textContent = "صار خطأ، جرّب مرة تانية."; });
});
</script>
</main></body></html>"""



def dashboard_html() -> str:
    """Arabic owner dashboard. Data loads only after the dashboard
    password (or the master key) is entered; the short-lived session
    token lives in sessionStorage (this tab only)."""
    return """<!DOCTYPE html>
<html lang="ar" dir="rtl"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>لوحة زوار BraimSec</title>
<style>
body{font-family:system-ui,sans-serif;background:#0b1020;color:#e6e9f5;
margin:0;padding:24px 16px 48px}
main{max-width:860px;margin:0 auto}
h1{font-size:26px;margin:0 0 4px} p.sub{color:#9aa3c7;margin:0 0 20px}
.card{background:#121833;border:1px solid #2a3358;border-radius:14px;
padding:18px;margin-bottom:16px}
.row{display:flex;gap:10px;flex-wrap:wrap}
input{flex:1;min-width:220px;padding:12px;border-radius:8px;
border:1px solid #2a3358;background:#0b1020;color:#e6e9f5;font-size:15px}
button{padding:12px 20px;border:0;border-radius:8px;background:#4f6df5;
color:#fff;font-size:15px;cursor:pointer}
button.ghost{background:#1b2350;border:1px solid #2a3358}
#msg{color:#ffb4b4;min-height:20px;margin-top:10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:12px}
.num{background:#121833;border:1px solid #2a3358;border-radius:14px;
padding:16px;text-align:center}
.num b{display:block;font-size:34px;line-height:1.1}
.num span{color:#9aa3c7;font-size:14px}
h2{font-size:19px;margin:26px 0 10px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{border-bottom:1px solid #2a3358;padding:8px 6px;text-align:right}
th{color:#9aa3c7}
ul{margin:0;padding-inline-start:20px;line-height:1.9}
.muted{color:#9aa3c7;font-size:13px}
[hidden]{display:none!important}
</style></head><body><main>
<h1>لوحة زوار BraimSec</h1>
<p class="sub">كم شخص دخل الموقع وشو عملوا — أرقام حقيقية من موقعنا،
بدون تتبع إعلاني.</p>

<div class="card" id="login-card">
  <div class="row">
    <input id="key" type="password" autocomplete="current-password"
      placeholder="كلمة سر اللوحة">
    <button id="go">دخول</button>
  </div>
  <div id="msg"></div>
  <p class="muted">كلمة السر خاصة باللوحة بس وبتروح لموقعنا فقط.
  الجلسة بتضل بهالتبويب وبتخلص بعد 8 ساعات.</p>
</div>

<div id="dash" hidden>
  <div class="row" style="justify-content:space-between;align-items:center">
    <p class="muted" id="updated"></p>
    <button class="ghost" id="refresh">تحديث الأرقام</button>
  </div>
  <div class="grid" id="cards"></div>

  <h2>أهم الصفحات (آخر 30 يوم)</h2>
  <div class="card"><ul id="pages"></ul></div>

  <h2>شو عملوا الزوار (آخر 30 يوم)</h2>
  <div class="card"><ul id="events"></ul></div>

  <h2>من وين إجوا (آخر 30 يوم)</h2>
  <div class="card"><ul id="refs"></ul></div>

  <h2>آخر الأحداث</h2>
  <div class="card" style="overflow-x:auto">
    <table><thead><tr><th>الوقت</th><th>الحدث</th><th>الصفحة</th>
    <th>الجهاز</th><th>المصدر</th></tr></thead>
    <tbody id="recent"></tbody></table>
  </div>
</div>

<script>
"use strict";
var LABELS = {pageview:"فتح صفحة", scan_submit:"بلّش فحص مجاني",
  pricing_click:"كبس على الأسعار", trial_click:"كبس على التجربة المجانية",
  whatsapp_click:"كبس على واتساب", news_click:"كبس على الأخبار",
  docs_click:"كبس على التوثيق"};
var $ = function(id){ return document.getElementById(id); };
function el(tag, text){ var e=document.createElement(tag);
  e.textContent = text; return e; }
function fillList(id, items, emptyText){
  var ul = $(id); ul.textContent = "";
  if (!items.length){ ul.appendChild(el("li", emptyText)); return; }
  items.forEach(function(t){ ul.appendChild(el("li", t)); });
}
function render(d){
  var cards = [
    [d.today.visitors, "زائر اليوم"],
    [d.today.pageviews, "صفحة انفتحت اليوم"],
    [d.last_7_days.visitors, "زائر آخر 7 أيام"],
    [d.last_30_days.visitors, "زائر آخر 30 يوم"],
    [d.last_30_days.pageviews, "صفحة آخر 30 يوم"]
  ];
  var grid = $("cards"); grid.textContent = "";
  cards.forEach(function(c){
    var box = document.createElement("div"); box.className = "num";
    box.appendChild(el("b", String(c[0])));
    box.appendChild(el("span", c[1]));
    grid.appendChild(box);
  });
  fillList("pages", d.top_pages.map(function(p){
    return p.path + " — " + p.pageviews + " مرة"; }),
    "لسا ما في زيارات مسجلة.");
  fillList("events", d.events_breakdown.map(function(e){
    return (LABELS[e.event] || e.event) + " — " + e.count + " مرة"; }),
    "لسا ما في أحداث.");
  fillList("refs", d.top_referrers.map(function(r){
    return r.domain + " — " + r.count + " مرة"; }),
    "لسا ما حدا إجا من موقع تاني (أو إجوا مباشرة).");
  var tb = $("recent"); tb.textContent = "";
  if (!d.recent.length){
    var tr = document.createElement("tr");
    var td = el("td", "لسا ما في أحداث — أول زائر بيظهر هون.");
    td.colSpan = 5; tr.appendChild(td); tb.appendChild(tr);
  }
  d.recent.forEach(function(r){
    var tr = document.createElement("tr");
    var when = new Date(r.at).toLocaleString("ar-LB");
    [when, LABELS[r.event] || r.event, r.path,
     r.device === "mobile" ? "موبايل" : "كمبيوتر",
     r.referrer_domain || "مباشرة"].forEach(function(v){
      tr.appendChild(el("td", v)); });
    tb.appendChild(tr);
  });
  $("updated").textContent = "آخر تحديث: " +
    new Date(d.generated_at).toLocaleString("ar-LB");
  $("login-card").hidden = true;
  $("dash").hidden = false;
}
function loadSummary(headers){
  return fetch("/api/analytics/summary", {headers: headers})
    .then(function(res){
      if (res.status === 401 || res.status === 403){
        sessionStorage.removeItem("braimsec_analytics_session");
        throw new Error("كلمة السر غلط، جرّب مرة تانية.");
      }
      if (!res.ok) throw new Error("صار خطأ بالسيرفر، جرّب بعد شوي.");
      return res.json();
    })
    .then(render)
    .catch(function(e){ $("msg").textContent = e.message; });
}
function load(password){
  $("msg").textContent = "";
  return fetch("/api/analytics/login", {method: "POST",
      headers: {"Content-Type": "application/json"},
      body: JSON.stringify({password: password})})
    .then(function(res){
      if (res.status === 429)
        throw new Error("محاولات كتيرة، استنى دقيقة وجرّب.");
      if (!res.ok) throw new Error("كلمة السر غلط، جرّب مرة تانية.");
      return res.json();
    })
    .then(function(d){
      sessionStorage.setItem("braimsec_analytics_session", d.session);
      return loadSummary({"X-Analytics-Session": d.session});
    })
    .catch(function(e){ $("msg").textContent = e.message; });
}
$("go").addEventListener("click", function(){
  var k = $("key").value.trim();
  if (k) load(k);
});
$("key").addEventListener("keydown", function(e){
  if (e.key === "Enter") $("go").click();
});
$("refresh").addEventListener("click", function(){
  var sess = sessionStorage.getItem("braimsec_analytics_session");
  if (sess) loadSummary({"X-Analytics-Session": sess});
});
var saved = sessionStorage.getItem("braimsec_analytics_session");
if (saved) loadSummary({"X-Analytics-Session": saved});
</script>
</main></body></html>"""
