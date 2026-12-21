"""Dashboard: OAuth callback landing + dependency.vuln filter label."""
import os

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def test_oauth_callback_opens_vcs_view():
    h = _html()
    assert 'get("vcs_connected")' in h
    assert 'showView("vcs")' in h
    assert "history.replaceState" in h


def test_dependency_vuln_notification_filter():
    h = _html()
    assert 'value="dependency.vuln"' in h
    assert '"dependency.vuln": t("sched.ev_dep")' in h
    assert '"sched.ev_dep": "🧩 ثغرة تبعيات"' in h
    assert '"sched.ev_dep": "🧩 Dependency vulnerability"' in h
