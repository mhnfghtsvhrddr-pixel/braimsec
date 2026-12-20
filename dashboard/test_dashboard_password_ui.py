"""Dashboard smoke tests for main-dashboard password login UI.

index.html must carry the password field + sign-in button beside the
API-key field, ar/en i18n, the login/logout wiring to
/api/dashboard/login|logout, the session kept in sessionStorage and
sent as X-Dashboard-Session on reads (api() + direct downloads).
"""
import os

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def test_password_field_and_button_in_header():
    h = _html()
    for needle in ['id="dash-pass"', 'id="dash-login-btn"',
                   'data-i18n-ph="hdr.dash_pass_ph"',
                   'data-i18n="hdr.dash_login"',
                   "onclick=\"dashLogin()\""]:
        assert needle in h, needle
    # Beside the API-key field, not replacing it.
    assert h.index('id="api-key"') < h.index('id="dash-pass"')


def test_login_logout_wiring_and_session_header():
    h = _html()
    for needle in ("async function dashLogin()",
                   "async function dashLogout()",
                   'fetch("/api/dashboard/login"',
                   'fetch("/api/dashboard/logout"',
                   '"braimsec_dashboard_session"',
                   '"X-Dashboard-Session"',
                   "sessionStorage.setItem("
                   "\"braimsec_dashboard_session\", j.session)",
                   "function authHeaders()"):
        assert needle in h, needle
    # Password itself is never persisted.
    assert 'localStorage.setItem("braimsec_dashboard' not in h


def test_i18n_ar_and_en():
    h = _html()
    for needle in ['"hdr.dash_pass_ph": "كلمة سر اللوحة"',
                   '"hdr.dash_login": "دخول اللوحة"',
                   '"hdr.dash_pass_ph": "Dashboard password"',
                   '"hdr.dash_login": "Dashboard sign-in"']:
        assert needle in h, needle
