"""Dashboard smoke tests for the security-certificates section.

index.html must carry the nav entry, view markup, i18n strings (ar+en),
the loader wired to GET /api/certificates, and the badge-embed copy.
"""
import os

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def test_seccerts_nav_and_view_markup():
    h = _html()
    for needle in ['id="nav-seccerts"', 'id="view-seccerts"',
                   'id="seccerts-wrap"', "showView('seccerts')",
                   "loadSecCerts()"]:
        assert needle in h, needle


def test_seccerts_i18n_ar_and_en():
    h = _html()
    for needle in ['"nav.seccerts": "🏅 الشهادات"',
                   '"nav.seccerts": "🏅 Certificates"',
                   '"seccerts.valid": "✅ صالحة"',
                   '"seccerts.expired": "⌛ منتهية"',
                   '"seccerts.revoked": "❌ ملغاة"',
                   '"seccerts.valid": "✅ Valid"']:
        assert needle in h, needle


def test_seccerts_api_and_badge_embed():
    h = _html()
    assert 'api("/certificates")' in h
    assert "async function loadSecCerts()" in h
    assert "async function copyBadgeEmbed(certNumber, btn)" in h
    assert "https://api.braimsec.world/verify/${certNumber}" in h
    assert "https://braimsec.world/assets/badge.svg" in h
    # verify + certificate page links come from the API payload
    assert "c.verify_url" in h
    assert "c.certificate_url" in h


def test_seccerts_view_switching():
    h = _html()
    assert '"seccerts"]' in h  # nav list includes the view
    assert 'document.getElementById("view-seccerts").hidden' in h
    assert 'if (name === "seccerts") loadSecCerts();' in h
