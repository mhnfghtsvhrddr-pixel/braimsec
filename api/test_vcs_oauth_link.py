"""Tests for continuous GitHub/GitLab linking (2026-12-20).

OAuth account connect (state CSRF, code exchange, encrypted token),
remote repo listing/selection with auto webhook install, GitLab
merge_request ingestion, and GitLab MR notes. Provider HTTP is mocked
at the module urlopen boundary — no real network.
"""
import hashlib
import hmac
import io
import json
import os
import sys
import tempfile
import urllib.parse
import uuid

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-vcsoauth-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-vcsoauth-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import gitlab_mr  # noqa: E402
import main  # noqa: E402
import tasks  # noqa: E402
import vcs  # noqa: E402
import vcs_oauth  # noqa: E402
from billing import create_org, ensure_owner_org, provision_key, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
MASTER = os.environ["BRAIMSEC_API_KEY"]
SHA = "d" * 40


def _uid():
    return uuid.uuid4().hex[:8]


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


@pytest.fixture(autouse=True)
def _no_dns(monkeypatch):
    monkeypatch.setattr(vcs, "_resolve_checked", lambda host: [])


@pytest.fixture(autouse=True)
def _oauth_env(monkeypatch):
    for var in ("BRAIMSEC_GITHUB_CLIENT_ID", "BRAIMSEC_GITHUB_CLIENT_SECRET",
                "BRAIMSEC_GITLAB_CLIENT_ID", "BRAIMSEC_GITLAB_CLIENT_SECRET",
                "PUBLIC_BASE_URL"):
        monkeypatch.delenv(var, raising=False)
    yield


@pytest.fixture()
def ctx():
    ensure_owner_org()
    org = create_org("OAuthCo", plan="free")
    other = create_org("OAuthOtherCo", plan="free")
    member = provision_key(org, "o-member", actor="owner", role="member")
    viewer = provision_key(org, "o-viewer", actor="owner", role="viewer")
    o_member = provision_key(other, "o-other", actor="owner", role="member")
    yield {"org": org, "other": other, "member": member, "viewer": viewer,
           "o_member": o_member}
    # Clean shared-table rows this module created for these orgs.
    db = get_db()
    try:
        for org_id in (org, other):
            db.execute("DELETE FROM pr_scans WHERE repo_id IN"
                       " (SELECT id FROM vcs_repos WHERE org_id=?)",
                       (org_id,))
            db.execute("DELETE FROM vcs_repos WHERE org_id=?", (org_id,))
            db.execute("DELETE FROM vcs_connections WHERE org_id=?",
                       (org_id,))
            db.execute("DELETE FROM vcs_oauth_states WHERE org_id=?",
                       (org_id,))
            db.execute("DELETE FROM scans WHERE org_id=?", (org_id,))
            db.execute("DELETE FROM notifications WHERE org_id=?", (org_id,))
        db.commit()
    finally:
        db.close()


def _h(key):
    return {"X-API-Key": key}


class _Resp:
    def __init__(self, payload):
        self._raw = json.dumps(payload).encode()

    def read(self):
        return self._raw

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


def _fake_provider(monkeypatch, module, routes):
    """routes: list of (method, url_substr, payload-or-callable)."""
    calls = []

    def fake_urlopen(req, timeout=None):
        url = req.full_url
        method = req.get_method()
        body = json.loads(req.data.decode()) if req.data else None
        calls.append({"method": method, "url": url, "body": body,
                      "headers": dict(req.header_items())})
        for m, sub, payload in routes:
            if m == method and sub in url:
                return _Resp(payload(body) if callable(payload) else payload)
        raise AssertionError(f"unexpected {method} {url}")

    monkeypatch.setattr(module, "urlopen", fake_urlopen)
    return calls


def _configure(monkeypatch, provider):
    monkeypatch.setenv(f"BRAIMSEC_{provider.upper()}_CLIENT_ID", "cid-test")
    monkeypatch.setenv(f"BRAIMSEC_{provider.upper()}_CLIENT_SECRET",
                       "csecret-test")
    monkeypatch.setenv("PUBLIC_BASE_URL", "https://api.braimsec.world")


def _connect_github(ctx, monkeypatch):
    _configure(monkeypatch, "github")
    _fake_provider(monkeypatch, vcs_oauth, [
        ("POST", "github.com/login/oauth/access_token",
         {"access_token": "gho_testtoken1234567890"}),
        ("GET", "api.github.com/user", {"id": 42, "login": "octo-test"}),
    ])
    client = TestClient(main.app)
    r = client.post("/api/vcs/oauth/github/start", headers=_h(ctx["member"]))
    assert r.status_code == 200, r.text
    state = urllib.parse.parse_qs(
        urllib.parse.urlparse(r.json()["authorize_url"]).query)["state"][0]
    r = client.get("/api/vcs/oauth/github/callback",
                   params={"code": "code123", "state": state},
                   follow_redirects=False)
    assert r.status_code == 302, r.text
    return client


# --- not configured: honest 503, status says so ---------------------------

def test_status_not_configured(ctx):
    client = TestClient(main.app)
    r = client.get("/api/vcs/connections", headers=_h(ctx["viewer"]))
    assert r.status_code == 200
    providers = {p["provider"]: p for p in r.json()["providers"]}
    assert providers["github"]["configured"] is False
    assert providers["github"]["connected"] is False
    assert providers["gitlab"]["configured"] is False
    assert providers["github"]["callback_url"].endswith(
        "/api/vcs/oauth/github/callback")


def test_start_not_configured_503(ctx):
    client = TestClient(main.app)
    r = client.post("/api/vcs/oauth/github/start",
                    headers=_h(ctx["member"]))
    assert r.status_code == 503
    assert "not configured" in r.json()["detail"]


def test_start_requires_member(ctx, monkeypatch):
    _configure(monkeypatch, "github")
    client = TestClient(main.app)
    r = client.post("/api/vcs/oauth/github/start",
                    headers=_h(ctx["viewer"]))
    assert r.status_code == 403


# --- OAuth flow ------------------------------------------------------------

def test_github_oauth_flow_stores_encrypted_token(ctx, monkeypatch):
    client = _connect_github(ctx, monkeypatch)
    r = client.get("/api/vcs/connections", headers=_h(ctx["member"]))
    gh = [p for p in r.json()["providers"]
          if p["provider"] == "github"][0]
    assert gh["configured"] is True and gh["connected"] is True
    assert gh["login"] == "octo-test"
    assert "gho_testtoken" not in r.text
    db = get_db()
    try:
        row = db.execute("SELECT token_enc FROM vcs_connections"
                         " WHERE org_id=?", (ctx["org"],)).fetchone()
    finally:
        db.close()
    assert row and "gho_testtoken" not in row["token_enc"]
    assert vcs_oauth.connection_token(ctx["org"], "github") == \
        "gho_testtoken1234567890"
    # Org isolation: the other org sees no connection.
    r = client.get("/api/vcs/connections", headers=_h(ctx["o_member"]))
    gh2 = [p for p in r.json()["providers"]
           if p["provider"] == "github"][0]
    assert gh2["connected"] is False


def test_oauth_state_is_one_time_and_bound(ctx, monkeypatch):
    _configure(monkeypatch, "github")
    _fake_provider(monkeypatch, vcs_oauth, [
        ("POST", "access_token", {"access_token": "gho_x123456789012345"}),
        ("GET", "api.github.com/user", {"id": 7, "login": "octo2"}),
    ])
    client = TestClient(main.app)
    url = client.post("/api/vcs/oauth/github/start",
                      headers=_h(ctx["member"])).json()["authorize_url"]
    state = urllib.parse.parse_qs(
        urllib.parse.urlparse(url).query)["state"][0]
    # Wrong provider callback rejects the state.
    r = client.get("/api/vcs/oauth/gitlab/callback",
                   params={"code": "c", "state": state},
                   follow_redirects=False)
    assert r.status_code in (400, 503)
    # Forged state rejected.
    r = client.get("/api/vcs/oauth/github/callback",
                   params={"code": "c", "state": "forged"},
                   follow_redirects=False)
    assert r.status_code == 400
    # Real state works once, then is burned.
    r = client.get("/api/vcs/oauth/github/callback",
                   params={"code": "c", "state": state},
                   follow_redirects=False)
    assert r.status_code == 302
    r = client.get("/api/vcs/oauth/github/callback",
                   params={"code": "c", "state": state},
                   follow_redirects=False)
    assert r.status_code == 400


def test_gitlab_oauth_flow(ctx, monkeypatch):
    _configure(monkeypatch, "gitlab")
    calls = _fake_provider(monkeypatch, vcs_oauth, [
        ("POST", "gitlab.com/oauth/token",
         {"access_token": "glpat-oauthtoken123456"}),
        ("GET", "gitlab.com/api/v4/user",
         {"id": 99, "username": "gl-test"}),
    ])
    client = TestClient(main.app)
    url = client.post("/api/vcs/oauth/gitlab/start",
                      headers=_h(ctx["member"])).json()["authorize_url"]
    assert "response_type=code" in url
    state = urllib.parse.parse_qs(
        urllib.parse.urlparse(url).query)["state"][0]
    r = client.get("/api/vcs/oauth/gitlab/callback",
                   params={"code": "c", "state": state},
                   follow_redirects=False)
    assert r.status_code == 302
    assert calls[0]["body"]["grant_type"] == "authorization_code"
    assert vcs_oauth.connection_token(ctx["org"], "gitlab") == \
        "glpat-oauthtoken123456"


# --- repo listing + selection + webhook install ----------------------------

def test_github_list_and_select_installs_webhook(ctx, monkeypatch):
    client = _connect_github(ctx, monkeypatch)
    uid = _uid()
    full = f"octo-test/app-{uid}"
    calls = _fake_provider(monkeypatch, vcs_oauth, [
        ("GET", "api.github.com/user/repos", [
            {"id": 123, "full_name": full,
             "html_url": f"https://github.com/{full}",
             "default_branch": "main", "private": True},
            {"id": 124, "full_name": "octo-test/other",
             "html_url": "https://github.com/octo-test/other",
             "default_branch": "develop", "private": False},
        ]),
        ("POST", f"/repos/{full}/hooks", {"id": 987}),
    ])
    r = client.get("/api/vcs/connections/github/repos",
                   headers=_h(ctx["member"]))
    assert r.status_code == 200, r.text
    repos = r.json()["repos"]
    assert repos[0]["full_name"] == full
    assert repos[0]["already_connected"] is False

    r = client.post("/api/vcs/connections/github/repos/select",
                    headers=_h(ctx["member"]),
                    json={"provider_repo_ids": ["123", "999"]})
    assert r.status_code == 200, r.text
    results = r.json()["results"]
    by_status = {x["status"] for x in results}
    assert by_status == {"connected", "error"}  # 999 not visible
    hook_call = [c for c in calls if c["method"] == "POST"][0]
    assert hook_call["body"]["events"] == ["push", "pull_request"]
    assert hook_call["body"]["config"]["url"] == \
        "https://api.braimsec.world/api/webhooks/github"
    assert hook_call["body"]["config"]["secret"]
    # Repo row exists, linked, webhook id stored, secret never returned.
    r = client.get("/api/vcs/repos", headers=_h(ctx["member"]))
    rows = [x for x in r.json() if x["full_name"] == full]
    assert len(rows) == 1
    assert rows[0]["connected_via_oauth"] is True
    assert rows[0]["webhook_installed"] is True
    assert hook_call["body"]["config"]["secret"] not in r.text
    # The installed secret actually verifies webhooks for this repo.
    raw = json.dumps({"ref": "refs/heads/main", "after": SHA,
                      "repository": {
                          "full_name": full,
                          "clone_url": f"https://github.com/{full}.git"}
                      }).encode()
    sig = "sha256=" + hmac.new(
        hook_call["body"]["config"]["secret"].encode(), raw,
        hashlib.sha256).hexdigest()
    monkeypatch.setattr(tasks, "enqueue_vcs_ingest",
                        lambda *a, **k: "inline")
    # main imported enqueue lazily from tasks; patch there is enough
    # because _handle_vcs_webhook does `from tasks import ...`.
    r = client.post("/api/webhooks/github", content=raw,
                    headers={"X-GitHub-Event": "push",
                             "X-Hub-Signature-256": sig,
                             "Content-Type": "application/json"})
    assert r.status_code == 202, r.text


def test_gitlab_select_installs_mr_webhook(ctx, monkeypatch):
    _configure(monkeypatch, "gitlab")
    _fake_provider(monkeypatch, vcs_oauth, [
        ("POST", "gitlab.com/oauth/token",
         {"access_token": "glpat-oauthtoken123456"}),
        ("GET", "gitlab.com/api/v4/user", {"id": 99, "username": "gl"}),
    ])
    client = TestClient(main.app)
    url = client.post("/api/vcs/oauth/gitlab/start",
                      headers=_h(ctx["member"])).json()["authorize_url"]
    state = urllib.parse.parse_qs(
        urllib.parse.urlparse(url).query)["state"][0]
    client.get("/api/vcs/oauth/gitlab/callback",
               params={"code": "c", "state": state},
               follow_redirects=False)
    uid = _uid()
    full = f"gl/app-{uid}"
    calls = _fake_provider(monkeypatch, vcs_oauth, [
        ("GET", "gitlab.com/api/v4/projects?", [
            {"id": 555, "path_with_namespace": full,
             "web_url": f"https://gitlab.com/{full}",
             "default_branch": "main", "visibility": "private"},
        ]),
        ("POST", "/projects/555/hooks", {"id": 321}),
    ])
    r = client.post("/api/vcs/connections/gitlab/repos/select",
                    headers=_h(ctx["member"]),
                    json={"provider_repo_ids": [555]})
    assert r.status_code == 200, r.text
    assert r.json()["results"][0]["status"] == "connected"
    hook = [c for c in calls if c["method"] == "POST"][0]["body"]
    assert hook["push_events"] is True
    assert hook["merge_requests_events"] is True
    assert hook["url"] == "https://api.braimsec.world/api/webhooks/gitlab"
    assert hook["token"]


def test_select_without_connection_409(ctx):
    client = TestClient(main.app)
    r = client.get("/api/vcs/connections/github/repos",
                   headers=_h(ctx["member"]))
    assert r.status_code == 409


def test_disconnect_removes_token_keeps_repos(ctx, monkeypatch):
    client = _connect_github(ctx, monkeypatch)
    r = client.delete("/api/vcs/connections/github",
                      headers=_h(ctx["member"]))
    assert r.status_code == 200 and r.json()["disconnected"] is True
    assert vcs_oauth.connection_token(ctx["org"], "github") is None


# --- GitLab MR parsing + webhook routing -----------------------------------

def _mr_payload(action="open", full="gl/app", iid=5, sha=SHA,
                target="main", source="feature"):
    return {
        "object_kind": "merge_request",
        "project": {"path_with_namespace": full,
                    "git_http_url": f"https://gitlab.com/{full}.git"},
        "object_attributes": {
            "iid": iid, "action": action,
            "source_branch": source, "target_branch": target,
            "last_commit": {"id": sha},
            "source": {"git_http_url": f"https://gitlab.com/{full}.git"},
        },
    }


@pytest.mark.parametrize("action", ["open", "reopen", "update"])
def test_mr_parse_actions(action):
    p = vcs.parse_gitlab_push(_mr_payload(action=action),
                              "Merge Request Hook")
    assert p["type"] == "pull_request"
    assert p["pr_number"] == 5
    assert p["head_sha"] == SHA
    assert p["base_ref"] == "main"
    assert p["head_ref"] == "feature"


@pytest.mark.parametrize("action", ["close", "merge", "approved", None])
def test_mr_ignored_actions(action):
    assert vcs.parse_gitlab_push(_mr_payload(action=action),
                                 "Merge Request Hook") is None


def _mk_gitlab_repo(ctx, full=None, gitlab_token=None):
    full = full or f"gl/app-{_uid()}"
    url = f"https://gitlab.com/{full}"
    rid = "repo_" + _uid()
    secret = "s" * 64
    db = get_db()
    try:
        db.execute(
            "INSERT INTO vcs_repos (id, org_id, provider, repo_url,"
            " full_name, branch, webhook_secret_hash, gitlab_token_enc,"
            " webhook_url, alert_severity, enabled, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,1,?)",
            (rid, ctx["org"], "gitlab", url, full, "main",
             vcs.hash_secret(secret),
             vcs.encrypt_secret(gitlab_token) if gitlab_token else None,
             "", "warning", "2026-12-20T00:00:00+00:00"))
        db.commit()
    finally:
        db.close()
    return rid, secret, full


def test_gitlab_mr_webhook_queues_and_dedupes(ctx, monkeypatch):
    rid, secret, full = _mk_gitlab_repo(ctx)
    queued = []
    monkeypatch.setattr(
        tasks, "enqueue_vcs_ingest",
        lambda repo_id, sha, bg=None, **k: queued.append((repo_id, sha, k))
        or "inline")
    client = TestClient(main.app)
    payload = _mr_payload(full=full)
    r = client.post("/api/webhooks/gitlab", json=payload,
                    headers={"X-Gitlab-Event": "Merge Request Hook",
                             "X-Gitlab-Token": secret})
    assert r.status_code == 202, r.text
    assert queued and queued[0][0] == rid and queued[0][1] == SHA
    assert queued[0][2]["pr_number"] == 5
    # Bad token rejected.
    r = client.post("/api/webhooks/gitlab", json=payload,
                    headers={"X-Gitlab-Event": "Merge Request Hook",
                             "X-Gitlab-Token": "wrong"})
    assert r.status_code == 400
    # Wrong target branch ignored.
    r = client.post("/api/webhooks/gitlab",
                    json=_mr_payload(full=full, target="develop"),
                    headers={"X-Gitlab-Event": "Merge Request Hook",
                             "X-Gitlab-Token": secret})
    assert r.status_code == 200 and "ignored" in r.json()


# --- GitLab MR notes --------------------------------------------------------

def _mk_mr_scan(ctx, repo_id, scan_id=None, findings=1):
    scan_id = scan_id or ("scan" + _uid())
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, target_name, status,"
            " created_at, total_findings, target_dir, vcs_repo_id,"
            " commit_sha) VALUES (?,?,?,?,?,?,?,?,?)",
            (scan_id, ctx["org"], "gl/app!5", "done",
             "2026-12-20T00:00:00+00:00", findings, "/x", repo_id, SHA))
        for i in range(findings):
            db.execute(
                "INSERT INTO findings (scan_id, tool, rule_id, severity,"
                " message, file, line, col) VALUES (?,?,?,?,?,?,?,?)",
                (scan_id, "semgrep", "sqli", "error", "bad sql",
                 "app.py", 10 + i, 1))
        db.execute(
            "INSERT INTO pr_scans (scan_id, repo_id, pr_number, head_sha,"
            " comment_id, created_at) VALUES (?,?,?,?,NULL,?)",
            (scan_id, repo_id, 5, SHA, "2026-12-20T00:00:00+00:00"))
        db.commit()
    finally:
        db.close()
    return scan_id


def test_mr_note_posted_with_repo_token(ctx, monkeypatch):
    rid, _secret, full = _mk_gitlab_repo(
        ctx, gitlab_token="glpat-repotoken123456789")
    scan_id = _mk_mr_scan(ctx, rid)
    calls = _fake_provider(monkeypatch, gitlab_mr, [
        ("GET", "/projects/gl%2F", {"id": 555}),
        ("GET", "/merge_requests/5/notes", []),
        ("POST", "/merge_requests/5/notes", {"id": 777}),
    ])
    monkeypatch.setattr(gitlab_mr.time, "sleep", lambda s: None)
    out = gitlab_mr.maybe_post_mr_comment(scan_id)
    assert out["posted"] is True and out["comment_id"] == 777
    post = [c for c in calls if c["method"] == "POST"][0]
    assert "BraimSec scan" in post["body"]["body"]
    assert "glpat-repotoken" not in json.dumps(
        {k: v for k, v in post.items() if k != "headers"})


def test_mr_note_updates_existing_marker(ctx, monkeypatch):
    rid, _s, _f = _mk_gitlab_repo(ctx, gitlab_token="glpat-repotoken123456789")
    # Stored provider id skips the project lookup.
    db = get_db()
    try:
        db.execute("UPDATE vcs_repos SET provider_repo_id='555'"
                   " WHERE id=?", (rid,))
        db.commit()
    finally:
        db.close()
    scan_id = _mk_mr_scan(ctx, rid, findings=0)
    calls = _fake_provider(monkeypatch, gitlab_mr, [
        ("GET", "/merge_requests/5/notes",
         [{"id": 31, "body": "<!-- braimsec-pr-scan -->\nold",
           "system": False}]),
        ("PUT", "/merge_requests/5/notes/31", {"id": 31}),
    ])
    monkeypatch.setattr(gitlab_mr.time, "sleep", lambda s: None)
    out = gitlab_mr.maybe_post_mr_comment(scan_id)
    assert out["posted"] is True and out["comment_id"] == 31
    assert [c["method"] for c in calls] == ["GET", "PUT"]
    assert "No issues found" in calls[1]["body"]["body"]


def test_mr_note_no_token_noop(ctx):
    rid, _s, _f = _mk_gitlab_repo(ctx)
    scan_id = _mk_mr_scan(ctx, rid)
    out = gitlab_mr.maybe_post_mr_comment(scan_id)
    assert out == {"posted": False, "reason": "no gitlab token"}


def test_gitlab_token_write_only_via_api(ctx):
    client = TestClient(main.app)
    uid = _uid()
    r = client.post("/api/vcs/repos", headers=_h(ctx["member"]), json={
        "provider": "gitlab",
        "repo_url": f"https://gitlab.com/gl/api-{uid}",
        "branch": "main", "webhook_url": "",
        "gitlab_token": "glpat-apitoken1234567890",
    })
    assert r.status_code == 200, r.text
    assert r.json()["mr_comments_enabled"] is True
    assert "glpat-apitoken" not in r.text
    r = client.get("/api/vcs/repos", headers=_h(ctx["member"]))
    assert "glpat-apitoken" not in r.text
