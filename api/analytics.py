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


def dashboard_html() -> str:
    """Arabic owner dashboard. Data loads only after the master key is
    entered; the key lives in sessionStorage (this tab only) and is sent
    solely to /api/analytics/summary on this same origin."""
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
    <input id="key" type="password" autocomplete="off"
      placeholder="الصق مفتاح المالك هون">
    <button id="go">دخول</button>
  </div>
  <div id="msg"></div>
  <p class="muted">المفتاح بيضل بهالتبويب بس وبيروح لموقعنا فقط،
  ما بينحفظ عند حدا تاني.</p>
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
function load(key){
  $("msg").textContent = "";
  return fetch("/api/analytics/summary",
      {headers: {"X-API-Key": key}})
    .then(function(res){
      if (res.status === 401 || res.status === 403){
        sessionStorage.removeItem("braimsec_owner_key");
        throw new Error("المفتاح غلط، جرّب مرة تانية.");
      }
      if (!res.ok) throw new Error("صار خطأ بالسيرفر، جرّب بعد شوي.");
      return res.json();
    })
    .then(function(d){
      sessionStorage.setItem("braimsec_owner_key", key);
      render(d);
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
  var k = sessionStorage.getItem("braimsec_owner_key");
  if (k) load(k);
});
var saved = sessionStorage.getItem("braimsec_owner_key");
if (saved) load(saved);
</script>
</main></body></html>"""
