"""OAuth account linking for GitHub / GitLab (continuous VCS integration).

Flow: an org member starts the link from the dashboard
(``POST /api/vcs/oauth/{provider}/start``), approves on the provider, and
the provider redirects to the public callback
(``GET /api/vcs/oauth/{provider}/callback``) with a one-time ``state``
(CSRF, SHA-256 hashed at rest, 10-minute TTL) that binds the callback to
the org that started it. The authorization code is exchanged for an access
token, stored Fernet-encrypted in ``vcs_connections`` (same key derivation
as webhook secrets — see ``vcs.encrypt_secret``) and never returned by any
API. With a connection, the org can list its provider repos and select
them: selection creates ``vcs_repos`` rows and installs the webhook
(push + pull_request / merge_requests) through the provider API, so every
push and every PR/MR update is scanned automatically and results are
commented back (``github_pr.py`` / ``gitlab_mr.py`` fall back to the
connection token when no per-repo PAT is registered).

Honest configuration gate: OAuth needs an OAuth App registered by the
platform owner on each provider. Until ``BRAIMSEC_GITHUB_CLIENT_ID`` /
``BRAIMSEC_GITHUB_CLIENT_SECRET`` (resp. ``BRAIMSEC_GITLAB_*``) are set in
the server environment, ``configured()`` is False, start returns 503 and
the dashboard shows "not configured yet" — the manual webhook path keeps
working regardless. No credentials are invented here.

Scopes requested (minimum for list + webhook install + PR/MR comments):
GitHub ``repo admin:repo_hook`` (private repos need ``repo``), GitLab
``api`` (project hooks and MR notes have no narrower scope).

``urlopen`` is a module-level name so tests monkeypatch it; no real
network in tests. Tokens/secrets never appear in logs or error strings.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, urlencode
from urllib.request import Request, urlopen

from database import get_db

log = logging.getLogger("braimsec.vcs_oauth")

PROVIDERS = ("github", "gitlab")
STATE_TTL = timedelta(minutes=10)
_HTTP_TIMEOUT_S = 20.0

_SCOPES = {
    "github": "repo admin:repo_hook",
    "gitlab": "api",
}
_AUTHORIZE_URL = {
    "github": "https://github.com/login/oauth/authorize",
    "gitlab": "https://gitlab.com/oauth/authorize",
}
_TOKEN_URL = {
    "github": "https://github.com/login/oauth/access_token",
    "gitlab": "https://gitlab.com/oauth/token",
}
_USER_URL = {
    "github": "https://api.github.com/user",
    "gitlab": "https://gitlab.com/api/v4/user",
}


class OAuthError(ValueError):
    """OAuth failure; ``status`` maps to the HTTP response."""

    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _client(provider: str) -> tuple[str, str]:
    cid = os.environ.get(f"BRAIMSEC_{provider.upper()}_CLIENT_ID", "")
    secret = os.environ.get(f"BRAIMSEC_{provider.upper()}_CLIENT_SECRET", "")
    return cid.strip(), secret.strip()


def configured(provider: str) -> bool:
    cid, secret = _client(provider)
    return bool(cid and secret)


def callback_url(provider: str) -> str:
    base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    path = f"/api/vcs/oauth/{provider}/callback"
    return f"{base}{path}" if base else path


def _check_provider(provider: str) -> str:
    provider = (provider or "").strip().lower()
    if provider not in PROVIDERS:
        raise OAuthError(f"Unknown provider {provider!r} "
                         "(expected github|gitlab)", status=404)
    return provider


# ---------------------------------------------------------------------------
# Provider HTTP (mockable; token only ever in Authorization header)
# ---------------------------------------------------------------------------

def _headers(provider: str, token: str | None = None) -> dict:
    h = {"Accept": "application/json", "User-Agent": "braimsec-vcs/1.0"}
    if provider == "github":
        h["Accept"] = "application/vnd.github+json"
        h["X-GitHub-Api-Version"] = "2022-11-28"
    if token:
        h["Authorization"] = f"Bearer {token}"
    return h


def _http_json(method: str, url: str, provider: str,
               token: str | None = None,
               payload: dict | None = None) -> dict | list:
    data = None
    headers = _headers(provider, token)
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=_HTTP_TIMEOUT_S) as resp:
            raw = (resp.read() or b"").decode("utf-8", "replace")
    except Exception as e:  # noqa: BLE001 - never leak token/secret
        raise OAuthError(
            f"{provider} API request failed: {type(e).__name__}",
            status=502) from None
    try:
        return json.loads(raw) if raw.strip() else {}
    except ValueError:
        raise OAuthError(f"{provider} API returned invalid JSON",
                         status=502) from None


# ---------------------------------------------------------------------------
# Connection storage
# ---------------------------------------------------------------------------

def get_connection(org_id: str, provider: str) -> dict | None:
    db = get_db()
    try:
        row = db.execute(
            "SELECT * FROM vcs_connections WHERE org_id=? AND provider=?"
            " ORDER BY updated_at DESC LIMIT 1",
            (org_id, provider)).fetchone()
        return dict(row) if row else None
    finally:
        db.close()


def connection_token(org_id: str, provider: str) -> str | None:
    """Decrypted OAuth token for the org's connection, or None."""
    conn = get_connection(org_id, provider)
    if not conn:
        return None
    from vcs import decrypt_secret  # deferred: import graph
    try:
        return decrypt_secret(conn["token_enc"])
    except Exception:  # noqa: BLE001 - corrupt row must not crash callers
        log.warning("vcs_oauth: stored token undecryptable for org %s %s",
                    org_id, provider)
        return None


def status(org_id: str) -> dict:
    """Per-provider link status for the dashboard (no secret material)."""
    out = []
    for provider in PROVIDERS:
        conn = get_connection(org_id, provider)
        out.append({
            "provider": provider,
            "configured": configured(provider),
            "connected": conn is not None,
            "login": conn["login"] if conn else None,
            "callback_url": callback_url(provider),
        })
    return {"providers": out}


def disconnect(org_id: str, provider: str) -> bool:
    """Delete the stored token. Linked repos stay (manual webhooks keep
    working); only the account link is removed."""
    provider = _check_provider(provider)
    db = get_db()
    try:
        cur = db.execute(
            "DELETE FROM vcs_connections WHERE org_id=? AND provider=?",
            (org_id, provider))
        db.execute(
            "UPDATE vcs_repos SET connection_id=NULL"
            " WHERE org_id=? AND provider=?", (org_id, provider))
        db.commit()
        return cur.rowcount > 0
    finally:
        db.close()


# ---------------------------------------------------------------------------
# OAuth flow: start (state) -> callback (exchange + store)
# ---------------------------------------------------------------------------

def start(org_id: str, provider: str) -> str:
    """Mint a one-time state and return the provider authorize URL."""
    provider = _check_provider(provider)
    if not configured(provider):
        raise OAuthError(
            f"{provider} OAuth is not configured yet: the platform owner "
            f"must register an OAuth App and set "
            f"BRAIMSEC_{provider.upper()}_CLIENT_ID/SECRET on the server. "
            "The manual webhook path works without it.", status=503)
    cid, _ = _client(provider)
    state = secrets.token_urlsafe(32)
    now = _now()
    db = get_db()
    try:
        db.execute("DELETE FROM vcs_oauth_states WHERE expires_at<=?",
                   (now.isoformat(),))
        db.execute(
            "INSERT INTO vcs_oauth_states"
            " (state_hash, org_id, provider, expires_at, created_at)"
            " VALUES (?,?,?,?,?)",
            (hashlib.sha256(state.encode()).hexdigest(), org_id, provider,
             (now + STATE_TTL).isoformat(), now.isoformat()))
        db.commit()
    finally:
        db.close()
    params = {
        "client_id": cid,
        "redirect_uri": callback_url(provider),
        "scope": _SCOPES[provider],
        "state": state,
    }
    if provider == "gitlab":
        params["response_type"] = "code"
    return f"{_AUTHORIZE_URL[provider]}?{urlencode(params)}"


def _consume_state(provider: str, state: str) -> str:
    """Validate + burn the state; returns the org_id that started it."""
    if not state:
        raise OAuthError("missing state", status=400)
    state_hash = hashlib.sha256(state.encode()).hexdigest()
    db = get_db()
    try:
        row = db.execute(
            "SELECT org_id, provider, expires_at FROM vcs_oauth_states"
            " WHERE state_hash=?", (state_hash,)).fetchone()
        if row is None or row["provider"] != provider:
            raise OAuthError("invalid state", status=400)
        db.execute("DELETE FROM vcs_oauth_states WHERE state_hash=?",
                   (state_hash,))
        db.commit()
        if datetime.fromisoformat(row["expires_at"]) <= _now():
            raise OAuthError("state expired — start the link again",
                             status=400)
        return row["org_id"]
    finally:
        db.close()


def complete(provider: str, code: str, state: str) -> dict:
    """Callback: verify state, exchange code, store encrypted token."""
    provider = _check_provider(provider)
    if not configured(provider):
        raise OAuthError(f"{provider} OAuth is not configured yet",
                         status=503)
    if not code:
        raise OAuthError("missing code", status=400)
    org_id = _consume_state(provider, state)
    cid, secret = _client(provider)
    payload = {
        "client_id": cid,
        "client_secret": secret,
        "code": code,
        "redirect_uri": callback_url(provider),
    }
    if provider == "gitlab":
        payload["grant_type"] = "authorization_code"
    token_resp = _http_json("POST", _TOKEN_URL[provider], provider,
                            payload=payload)
    token = (token_resp or {}).get("access_token") or ""
    if not token:
        raise OAuthError(f"{provider} token exchange failed", status=502)
    user = _http_json("GET", _USER_URL[provider], provider, token=token)
    user_id = str((user or {}).get("id") or "")
    login = (user or {}).get("login") or (user or {}).get("username") or ""
    if not user_id:
        raise OAuthError(f"{provider} user lookup failed", status=502)
    from vcs import encrypt_secret  # deferred: import graph
    now = _now().isoformat()
    conn_id = uuid.uuid4().hex[:12]
    db = get_db()
    try:
        db.execute(
            "INSERT INTO vcs_connections (id, org_id, provider,"
            " provider_user_id, login, token_enc, scope, created_at,"
            " updated_at) VALUES (?,?,?,?,?,?,?,?,?)"
            " ON CONFLICT(org_id, provider, provider_user_id) DO UPDATE SET"
            " login=excluded.login, token_enc=excluded.token_enc,"
            " scope=excluded.scope, updated_at=excluded.updated_at",
            (conn_id, org_id, provider, user_id, login,
             encrypt_secret(token), _SCOPES[provider], now, now))
        db.commit()
    finally:
        db.close()
    log.info("vcs_oauth: %s connected for org %s as %s",
             provider, org_id, login)
    return {"provider": provider, "org_id": org_id, "login": login}


# ---------------------------------------------------------------------------
# Remote repo listing + selection (creates repos, installs webhooks)
# ---------------------------------------------------------------------------

def _list_all_pages(base_url: str, provider: str, token: str) -> list:
    """Fetch every page of a provider list endpoint (100/page).

    Both GitHub and GitLab paginate with ``?page=N``; stopping at page
    1 silently hid every repo past the first 100 from the picker.
    Capped at 20 pages (2000 repos) so a huge account cannot hang the
    dashboard request forever.
    """
    out: list = []
    sep = "&" if "?" in base_url else "?"
    for page in range(1, 21):
        raw = _http_json("GET", f"{base_url}{sep}page={page}",
                         provider, token=token)
        if not isinstance(raw, list) or not raw:
            break
        out.extend(raw)
        if len(raw) < 100:
            break
    return out


def list_remote_repos(org_id: str, provider: str) -> list[dict]:
    """Repos visible to the connected account, normalized for the UI."""
    provider = _check_provider(provider)
    token = connection_token(org_id, provider)
    if not token:
        raise OAuthError(f"{provider} account is not connected",
                         status=409)
    if provider == "github":
        raw = _list_all_pages(
            "https://api.github.com/user/repos?per_page=100"
            "&affiliation=owner,collaborator,organization_member"
            "&sort=updated", provider, token)
        repos = [{
            "provider_repo_id": str(r.get("id") or ""),
            "full_name": r.get("full_name") or "",
            "repo_url": r.get("html_url") or r.get("clone_url") or "",
            "default_branch": r.get("default_branch") or "main",
            "private": bool(r.get("private")),
        } for r in (raw or []) if isinstance(r, dict)]
    else:
        raw = _list_all_pages(
            "https://gitlab.com/api/v4/projects?membership=true"
            "&per_page=100&order_by=last_activity_at", provider, token)
        repos = [{
            "provider_repo_id": str(r.get("id") or ""),
            "full_name": r.get("path_with_namespace") or "",
            "repo_url": r.get("web_url") or r.get("http_url_to_repo") or "",
            "default_branch": r.get("default_branch") or "main",
            "private": (r.get("visibility") or "private") != "public",
        } for r in (raw or []) if isinstance(r, dict)]
    db = get_db()
    try:
        linked = {r["repo_url"] for r in db.execute(
            "SELECT repo_url FROM vcs_repos WHERE org_id=? AND provider=?",
            (org_id, provider)).fetchall()}
    finally:
        db.close()
    from vcs import normalize_repo_url
    for repo in repos:
        try:
            repo["already_connected"] = (
                normalize_repo_url(repo["repo_url"]) in linked)
        except ValueError:
            repo["already_connected"] = False
    return repos


def install_webhook(provider: str, token: str, remote: dict,
                    receiver_url: str, secret: str) -> str:
    """Create the provider webhook; returns its id (as text).

    GitHub: push + pull_request. GitLab: push + merge request events.
    Raises OAuthError on provider failure (message carries no secret).
    """
    if provider == "github":
        full = quote(remote["full_name"], safe="/")
        out = _http_json(
            "POST", f"https://api.github.com/repos/{full}/hooks",
            provider, token=token,
            payload={
                "name": "web", "active": True,
                "events": ["push", "pull_request"],
                "config": {"url": receiver_url,
                           "content_type": "json",
                           "secret": secret,
                           "insecure_ssl": "0"},
            })
    else:
        pid = quote(str(remote["provider_repo_id"]), safe="")
        out = _http_json(
            "POST", f"https://gitlab.com/api/v4/projects/{pid}/hooks",
            provider, token=token,
            payload={
                "url": receiver_url,
                "push_events": True,
                "merge_requests_events": True,
                "token": secret,
                "enable_ssl_verification": True,
            })
    hook_id = str((out or {}).get("id") or "")
    if not hook_id:
        raise OAuthError(f"{provider} webhook install failed", status=502)
    return hook_id


def select_repos(org_id: str, provider: str, provider_repo_ids: list,
                 receiver_url: str) -> list[dict]:
    """Connect the chosen repos: vcs_repos row + auto-installed webhook.

    Only repos actually visible to the connected account can be selected
    (ids are matched against the provider listing — the client cannot
    inject arbitrary URLs). Per-repo results; one failure does not abort
    the rest, and a repo whose webhook install fails is rolled back so
    the dashboard never shows a silently-unwatched repo.
    """
    provider = _check_provider(provider)
    if not isinstance(provider_repo_ids, list) or not provider_repo_ids:
        raise OAuthError("provider_repo_ids: non-empty list required")
    wanted = {str(i) for i in provider_repo_ids}
    token = connection_token(org_id, provider)
    conn = get_connection(org_id, provider)
    if not token or not conn:
        raise OAuthError(f"{provider} account is not connected",
                         status=409)
    remote_by_id = {r["provider_repo_id"]: r
                    for r in list_remote_repos(org_id, provider)}
    from vcs import (encrypt_secret, generate_webhook_secret, hash_secret,
                     validate_branch, validate_repo_url)
    results = []
    for repo_id in sorted(wanted):
        remote = remote_by_id.get(repo_id)
        if remote is None:
            results.append({"provider_repo_id": repo_id,
                            "status": "error",
                            "error": "repo not visible to the "
                                     "connected account"})
            continue
        try:
            repo_url = validate_repo_url(remote["repo_url"])
            branch = validate_branch(remote["default_branch"] or "main")
        except ValueError as e:
            results.append({"full_name": remote["full_name"],
                            "status": "error", "error": str(e)})
            continue
        secret = generate_webhook_secret()
        enc = encrypt_secret(secret) if provider == "github" else None
        rid = uuid.uuid4().hex[:12]
        db = get_db()
        try:
            existing = db.execute(
                "SELECT * FROM vcs_repos WHERE org_id=? AND repo_url=?",
                (org_id, repo_url)).fetchone()
            if existing:
                # Re-link: rotate the secret so the auto-installed
                # webhook and our stored hash/enc agree.
                rid = existing["id"]
                db.execute(
                    "UPDATE vcs_repos SET provider=?, full_name=?,"
                    " branch=?, webhook_secret_hash=?,"
                    " webhook_secret_enc=?, connection_id=?,"
                    " provider_repo_id=?, enabled=1 WHERE id=?",
                    (provider, remote["full_name"], branch,
                     hash_secret(secret), enc, conn["id"], repo_id, rid))
            else:
                db.execute(
                    "INSERT INTO vcs_repos (id, org_id, project_id,"
                    " provider, repo_url, full_name, branch,"
                    " webhook_secret_hash, webhook_secret_enc,"
                    " connection_id, provider_repo_id, webhook_url,"
                    " alert_severity, created_at)"
                    " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rid, org_id, None, provider, repo_url,
                     remote["full_name"], branch, hash_secret(secret),
                     enc, conn["id"], repo_id, "", "warning",
                     _now().isoformat()))
            db.commit()
        finally:
            db.close()
        try:
            hook_id = install_webhook(provider, token, remote,
                                      receiver_url, secret)
        except OAuthError as e:
            db = get_db()
            try:
                if not existing:
                    db.execute("DELETE FROM vcs_repos WHERE id=?", (rid,))
                else:
                    # Restore the pre-relink row verbatim: the secret
                    # was already rotated above, and leaving the new
                    # hash/enc in place would break the repo's existing
                    # (manual) webhook, which still signs with the old
                    # secret.
                    old = dict(existing)
                    db.execute(
                        "UPDATE vcs_repos SET provider=?, full_name=?,"
                        " branch=?, webhook_secret_hash=?,"
                        " webhook_secret_enc=?, connection_id=?,"
                        " provider_repo_id=?, enabled=? WHERE id=?",
                        (old["provider"], old["full_name"], old["branch"],
                         old["webhook_secret_hash"],
                         old["webhook_secret_enc"], old["connection_id"],
                         old["provider_repo_id"], old["enabled"], rid))
                db.commit()
            finally:
                db.close()
            results.append({"full_name": remote["full_name"],
                            "status": "error", "error": str(e)})
            continue
        db = get_db()
        try:
            db.execute("UPDATE vcs_repos SET webhook_id=? WHERE id=?",
                       (hook_id, rid))
            db.commit()
        finally:
            db.close()
        results.append({"full_name": remote["full_name"],
                        "status": "connected", "repo_id": rid,
                        "webhook_id": hook_id})
    return results
