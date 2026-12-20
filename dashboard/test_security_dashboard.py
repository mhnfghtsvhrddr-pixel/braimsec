"""Dashboard smoke tests for the integrated security tab.

index.html must carry the nav entry, view markup, i18n strings (ar+en),
the loader wired to GET /api/security/overview, the four folded
severity counters, the SVG trend (no external libraries), the
new/fixed/persisting change section, an honest empty state, and HTML
escaping of every data-derived string it renders.
"""
import os

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def test_security_nav_and_view_markup():
    h = _html()
    for needle in ['id="nav-security"', 'id="view-security"',
                   'id="sec-wrap"', "showView('security')",
                   "loadSecurityOverview()"]:
        assert needle in h, needle


def test_security_i18n_ar_and_en():
    h = _html()
    for needle in ['"nav.security": "🛡️ الأمن"',
                   '"nav.security": "🛡️ Security"',
                   '"sec.critical": "حرجة"',
                   '"sec.high": "عالية"',
                   '"sec.medium": "متوسطة"',
                   '"sec.low": "منخفضة"',
                   '"sec.critical": "Critical"',
                   '"sec.empty": "لا فحوصات بعد',
                   '"sec.state_clean": "✅ نظيف"']:
        assert needle in h, needle


def test_security_api_and_renderers():
    h = _html()
    assert 'api("/security/overview")' in h
    assert "async function loadSecurityOverview()" in h
    for fn in ("renderSecCards", "renderSecTrend",
               "renderSecProjects", "renderSecRecent"):
        assert f"function {fn}(" in h, fn
    # four folded severities + change buckets rendered from the payload
    assert 'const SEC_SEVS = ["critical", "high", "medium", "low"];' in h
    for needle in ("s.changes.new", "s.changes.fixed",
                   "s.changes.persisting", "p.changes.fix_rate",
                   "p.fix_state", "p.triage"):
        assert needle in h, needle
    # inline SVG trend, no chart library / CDN
    assert "<svg viewBox=" in h
    assert "cdn" not in h.lower()


def test_security_escapes_data_strings():
    h = _html()
    start = h.index("/* ---------- لوحة التحكم الأمنية ---------- */")
    end = h.index("/* ---------- شهادات الأمان ---------- */")
    block = h[start:end]
    # project/target names and dates from the API are escaped
    for needle in ("esc(name)", "esc(p.target_name)",
                   "esc(s.target_name", "esc(fmtDT("):
        assert needle in block, needle


def test_security_view_switching():
    h = _html()
    assert '"security", "scans"' in h  # nav list includes the view
    assert 'document.getElementById("view-security").hidden' in h
    assert 'if (name === "security") loadSecurityOverview();' in h
