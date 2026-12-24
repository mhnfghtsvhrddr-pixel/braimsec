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
    "payment_click",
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
body{font-family:Tajawal,Inter,system-ui,sans-serif;background:#050c1d;color:#e6e9f5;
margin:0;padding:24px 16px}
main{max-width:520px;margin:0 auto}
.card{background:#0a1730;border:1px solid #1b2c52;border-radius:14px;
padding:20px}
input{width:100%;box-sizing:border-box;padding:12px;border-radius:8px;
border:1px solid #1b2c52;background:#050c1d;color:#e6e9f5;font-size:16px;
margin-bottom:12px}
button{width:100%;padding:13px;border:0;border-radius:8px;
background:#2f6bff;color:#fff;font-size:16px;cursor:pointer}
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
body{font-family:Tajawal,Inter,system-ui,sans-serif;background:#050c1d;color:#e6e9f5;
margin:0;padding:24px 16px 48px}
main{max-width:860px;margin:0 auto}
h1{font-size:26px;margin:0 0 4px} p.sub{color:#9aa3c7;margin:0 0 20px}
.card{background:#0a1730;border:1px solid #1b2c52;border-radius:14px;
padding:18px;margin-bottom:16px}
.row{display:flex;gap:10px;flex-wrap:wrap}
input{flex:1;min-width:220px;padding:12px;border-radius:8px;
border:1px solid #1b2c52;background:#050c1d;color:#e6e9f5;font-size:15px}
button{padding:12px 20px;border:0;border-radius:8px;background:#2f6bff;
color:#fff;font-size:15px;cursor:pointer}
button.ghost{background:#0a1730;border:1px solid #1b2c52}
#msg{color:#ffb4b4;min-height:20px;margin-top:10px}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));
gap:12px}
.num{background:#0a1730;border:1px solid #1b2c52;border-radius:14px;
padding:16px;text-align:center}
.num b{display:block;font-size:34px;line-height:1.1}
.num span{color:#9aa3c7;font-size:14px}
h2{font-size:19px;margin:26px 0 10px}
table{width:100%;border-collapse:collapse;font-size:14px}
th,td{border-bottom:1px solid #1b2c52;padding:8px 6px;text-align:right}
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

  <h2 id="kpi-title">مؤشرات الشهر</h2>
  <div class="card">
    <div class="row" style="align-items:center">
      <input id="kpi-month" type="month" style="flex:0 1 200px">
      <button class="ghost" id="kpi-load">عرض الشهر</button>
      <button class="ghost" id="lang-toggle">English</button>
    </div>
    <div class="grid" id="kpi-cards" style="margin-top:14px"></div>
    <h2 id="funnel-title">قمع الزوار</h2>
    <div class="grid" id="funnel-cards" style="margin-top:14px"></div>
    <p class="muted" id="funnel-note"></p>
    <ul id="kpi-notes" style="margin-top:12px"></ul>
    <h2 id="kpi-history-title">آخر 6 أشهر</h2>
    <div style="overflow-x:auto"><table><thead><tr id="kpi-history-head">
    </tr></thead><tbody id="kpi-history"></tbody></table></div>
    <h2 id="goals-title">أهداف أولية (قابلة للتعديل)</h2>
    <div id="goals-form"></div>
    <button id="goals-save" style="margin-top:10px">حفظ الأهداف</button>
    <div id="goals-msg" class="muted"></div>
  </div>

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
  payment_click:"كبس على الدفع",
  whatsapp_click:"كبس على واتساب", news_click:"كبس على الأخبار",
  docs_click:"كبس على التوثيق",
  trial_step_start:"بلّش خطوة فحص التجربة",
  trial_step_complete:"كمّل فحص التجربة",
  trial_step_fail:"فشلت خطوة فحص التجربة",
  trial_cancel:"وقف متابعة فحص التجربة",
  trial_retry:"عاد محاولة فحص التجربة"};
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
var LANG = "ar";
var KT = {
 ar:{title:"مؤشرات الشهر",hist:"آخر 6 أشهر",goals:"أهداف أولية (قابلة للتعديل)",
  save:"حفظ الأهداف",saved:"انحفظت الأهداف ✅",nodata:"بيانات غير كافية بعد",
  visitors:"زائر",signups:"تسجيل جديد",signupRate:"معدل التسجيل",
  paid:"عميل دافع",conversion:"التحويل لاشتراك مدفوع",retention:"الاحتفاظ",
  recall:"دقة الكشف (recall)",fp:"إنذارات كاذبة",median:"وسيط زمن الفحص (ثانية)",
  costPaid:"تكلفة لكل عميل دافع ($)",costTotal:"تكلفة التشغيل التقديرية ($)",
  month:"الشهر",scans:"فحوصات منتهية",goal:"الهدف الأولي",
  funnel:"قمع الزوار: من الزيارة للدفع",
  fVisitors:"زائر",fScanStart:"بلّش فحصاً مجانياً",
  fScanDone:"كمّل الفحص المجاني",fSignup:"سجّل حساباً",
  fPaid:"صار عميلاً دافعاً (جديد)",
  fNote:"أعداد شهرية من سجلات السيرفر (مو تتبع متصفح)، ومو مجموعة زوار وحدة: التسجيل هالشهر ممكن يكون من فحص الشهر الماضي، فالنسبة ممكن تتجاوز 100% بالأعداد الصغيرة. أي نسبة مقامها صفر بتظهر «بيانات غير كافية بعد» بدل رقم مخترع.",
  notes:["الدافع = فاتورة مدفوعة مؤكدة فقط، التجربة ما بتنحسب.",
   "التكلفة تقديرية: سيرفر + دومين + استعمال ذكاء اصطناعي.",
   "أرقام الزوار مؤشر من موقعنا، ممكن يوصلها حدث وهمي."]},
 en:{title:"Monthly KPIs",hist:"Last 6 months",goals:"Initial goals (editable)",
  save:"Save goals",saved:"Goals saved",nodata:"Not enough data yet",
  visitors:"Visitors",signups:"New signups",signupRate:"Signup rate",
  paid:"Paid customers",conversion:"Conversion to paid",retention:"Retention",
  recall:"Detection recall",fp:"False positives",median:"Median scan (sec)",
  costPaid:"Cost per paid customer ($)",costTotal:"Est. operating cost ($)",
  month:"Month",scans:"Finished scans",goal:"Initial goal",
  funnel:"Visitor funnel: visit to paid",
  fVisitors:"Visitors",fScanStart:"Started a free scan",
  fScanDone:"Completed the free scan",fSignup:"Signed up",
  fPaid:"Became a paid customer (new)",
  fNote:"Monthly totals from server ledgers (not browser tracking), not a single cohort: this month's signup may come from last month's scan, so a rate can exceed 100% at tiny volumes. Any rate with a zero denominator shows as not enough data instead of an invented number.",
  notes:["Paid = confirmed paid invoice only; trials never count.",
   "Cost is an estimate: server + domain + AI usage.",
   "Visitor numbers are a first-party indicator; fake events possible."]}
};
var lastKpi = null;
function pct(v){ return v === null || v === undefined ? KT[LANG].nodata
  : (v*100).toFixed(1) + "%"; }
function num(v){ return v === null || v === undefined ? KT[LANG].nodata
  : String(Math.round(v*100)/100); }
function renderKpi(d){
  lastKpi = d;
  var t = KT[LANG], c = d.current, g = d.goals, a = d.accuracy;
  $("kpi-title").textContent = t.title + " — " + d.month;
  $("kpi-history-title").textContent = t.hist;
  $("goals-title").textContent = t.goals;
  $("goals-save").textContent = t.save;
  $("lang-toggle").textContent = LANG === "ar" ? "English" : "عربي";
  document.documentElement.lang = LANG;
  document.documentElement.dir = LANG === "ar" ? "rtl" : "ltr";
  var cards = [
    [c.visitors, t.visitors], [c.signups, t.signups],
    [pct(c.signup_rate), t.signupRate + " (" + t.goal + " " + pct(g.signup_rate) + ")"],
    [c.paid_customers, t.paid],
    [pct(c.conversion_rate), t.conversion + " (" + t.goal + " " + pct(g.conversion_rate) + ")"],
    [pct(c.retention.rate), t.retention + " (" + t.goal + " " + pct(g.retention_rate) + ")"],
    [a.available ? pct(a.recall) : t.nodata,
     t.recall + " (" + t.goal + " " + pct(g.recall) + ")"],
    [a.available ? pct(a.false_positive_rate) : t.nodata,
     t.fp + " (" + t.goal + " ≤" + pct(g.false_positive_rate) + ")"],
    [num(c.scan_duration_seconds.median),
     t.median + " (" + t.goal + " ≤" + g.median_scan_seconds + ")"],
    [num(c.operating_cost.per_paid_customer_usd),
     t.costPaid + " (" + t.goal + " ≤" + g.cost_per_paid_usd + ")"],
    [num(c.operating_cost.total_usd), t.costTotal],
    [c.scans_finished, t.scans]
  ];
  var grid = $("kpi-cards"); grid.textContent = "";
  cards.forEach(function(x){
    var box = document.createElement("div"); box.className = "num";
    box.appendChild(el("b", String(x[0])));
    box.appendChild(el("span", x[1]));
    grid.appendChild(box);
  });
  fillList("kpi-notes", t.notes, "");
  $("funnel-title").textContent = t.funnel;
  $("funnel-note").textContent = t.fNote;
  var f = c.funnel || {rates:{}};
  var fcards = [
    [f.visitors, t.fVisitors],
    [f.scan_started + " (" + pct(f.rates.visitor_to_scan) + ")", t.fScanStart],
    [f.scan_completed + " (" + pct(f.rates.scan_completion) + ")", t.fScanDone],
    [f.signups + " (" + pct(f.rates.scan_to_signup) + ")", t.fSignup],
    [f.paid + " (" + pct(f.rates.signup_to_paid) + ")", t.fPaid]
  ];
  var fgrid = $("funnel-cards"); fgrid.textContent = "";
  fcards.forEach(function(x){
    var box = document.createElement("div"); box.className = "num";
    box.appendChild(el("b", String(x[0])));
    box.appendChild(el("span", x[1]));
    fgrid.appendChild(box);
  });
  var head = $("kpi-history-head"); head.textContent = "";
  [t.month,t.visitors,t.signups,t.paid,t.scans].forEach(function(h){
    head.appendChild(el("th", h)); });
  var tb = $("kpi-history"); tb.textContent = "";
  d.history.forEach(function(h){
    var tr = document.createElement("tr");
    [h.month,h.visitors,h.signups,h.paid_customers,h.scans_finished]
      .forEach(function(v){ tr.appendChild(el("td", String(v))); });
    tb.appendChild(tr);
  });
  var form = $("goals-form"); form.textContent = "";
  Object.keys(g).forEach(function(k){
    var row = document.createElement("div"); row.className = "row";
    row.style.marginBottom = "8px";
    var lab = el("span", k); lab.style.flex = "1 1 180px";
    var inp = document.createElement("input");
    inp.type = "number"; inp.step = "any"; inp.min = "0";
    inp.value = g[k]; inp.dataset.goal = k; inp.style.flex = "0 1 140px";
    row.appendChild(lab); row.appendChild(inp); form.appendChild(row);
  });
  if (!$("kpi-month").value) $("kpi-month").value = d.month;
}
function loadKpi(headers){
  var m = $("kpi-month").value;
  return fetch("/api/analytics/kpi" + (m ? "?month=" + m : ""),
      {headers: headers})
    .then(function(res){ return res.ok ? res.json() : null; })
    .then(function(d){ if (d) renderKpi(d); })
    .catch(function(){});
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
    .then(function(d){ render(d); loadKpi(headers); })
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
$("kpi-load").addEventListener("click", function(){
  var sess = sessionStorage.getItem("braimsec_analytics_session");
  if (sess) loadKpi({"X-Analytics-Session": sess});
});
$("lang-toggle").addEventListener("click", function(){
  LANG = LANG === "ar" ? "en" : "ar";
  if (lastKpi) renderKpi(lastKpi);
});
$("goals-save").addEventListener("click", function(){
  var sess = sessionStorage.getItem("braimsec_analytics_session");
  if (!sess) return;
  var goals = {};
  document.querySelectorAll("[data-goal]").forEach(function(inp){
    goals[inp.dataset.goal] = parseFloat(inp.value);
  });
  fetch("/api/analytics/kpi/goals", {method: "POST",
    headers: {"Content-Type": "application/json",
              "X-Analytics-Session": sess},
    body: JSON.stringify({goals: goals})})
  .then(function(res){ return res.json().catch(function(){return {};})
    .then(function(d){ return {ok: res.ok, d: d}; }); })
  .then(function(r){
    $("goals-msg").textContent = r.ok ? KT[LANG].saved
      : ((r.d && r.d.detail) || "error");
    if (r.ok) loadKpi({"X-Analytics-Session": sess});
  })
  .catch(function(){ $("goals-msg").textContent = "error"; });
});
</script>
</main></body></html>"""
