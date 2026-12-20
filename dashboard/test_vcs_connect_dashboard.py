"""Dashboard smoke tests for GitHub/GitLab continuous linking.

The VCS view must carry the OAuth connect cards (honest not-configured
state), repo picker, manual webhook steps and CI copy examples, wired
to the /api/vcs/connections + /api/vcs/oauth endpoints.
"""
import os

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def test_vcs_connect_markup_and_wiring():
    h = _html()
    for needle in ['id="view-vcs"', 'api("/vcs/connections")',
                   "/vcs/oauth/${provider}/start",
                   "/vcs/connections/${provider}/repos",
                   "/repos/select",
                   "loadVcsConnections"]:
        assert needle in h, needle


def test_vcs_not_configured_honest_state():
    h = _html()
    assert "غير مهيأ بعد — يحتاج تسجيل OAuth App" in h
    assert "not configured" in h.lower()


def test_vcs_ci_examples_present():
    h = _html()
    assert "BRAIMSEC_API_KEY" in h
    assert "GitLab CI" in h
    assert "braimsec.sarif" in h
