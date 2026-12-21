"""VCS integration (v1): scan a repo automatically on every push.

Supported providers: GitHub and GitLab. Flow:

1.  The customer registers a repo (``POST /api/vcs/repos``) and gets a
    one-time webhook secret plus the public receiver URL to paste into the
    provider's webhook settings.
2.  On push, the provider POSTs to ``/api/webhooks/github`` (or ``/gitlab``).
    GitHub is verified with ``X-Hub-Signature-256`` (HMAC-SHA256 over the raw
    body); GitLab with the ``X-Gitlab-Token`` header. Non-push events and
    pushes to unwatched branches are ignored.
3.  A verified push shallow-clones the pushed commit and creates a scan
    through the normal ``_new_scan`` path (quota, sandbox engines, alerts).
4.  New findings above the repo's severity threshold are delivered through the
    existing alert infrastructure (webhooks); FP suppressions are honoured.

``pull_request`` events for PRs targeting the watched branch are ingested the
same way (the head commit is scanned, possibly from a fork) and the result
is posted as a comment on the PR thread — see ``github_pr.py``. GitLab
``merge_request`` events are the mirror image (see ``gitlab_mr.py``).
Posting requires a token registered on the repo (``github_token`` /
``gitlab_token``, write-only, stored encrypted) or an OAuth account
connection (``vcs_oauth.py``); the token is used solely for commenting and
webhook management, never for cloning.

Security notes
--------------
* Repo URLs are strictly validated: https only, no credentials/ports, host
  must be on the ``BRAIMSEC_VCS_HOSTS`` allowlist (default
  ``github.com,gitlab.com``), and DNS must not resolve to a blocked range
  (fail-closed, mirrors ``ssrf_guard``).
* The webhook secret is stored as a SHA-256 hash (shown once at registration,
  like API keys). GitLab tokens are verified by hashing the presented token.
  GitHub's HMAC-SHA256 protocol cryptographically *requires* the raw secret
  at verification time, so for ``github`` repos the raw secret is *additionally*
  stored encrypted-at-rest (Fernet, key derived from ``BRAIMSEC_API_KEY``) in
  ``webhook_secret_enc``. GitLab repos never populate that column.
* Secrets/tokens are never written to logs.
"""
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import subprocess
import uuid
from datetime import datetime, timezone
from urllib.parse import urlsplit

from database import get_db
from scheduler import (SEVERITY_ORDER, _scan_findings, _send_email_alerts,
                       _send_telegram_alerts, _suppressed_fps,
                       finding_fingerprint, send_alert)
from ssrf_guard import _resolve_checked  # noqa: F401  (fail-closed DNS check)

log = logging.getLogger("braimsec.vcs")

VCS_PROVIDERS = ("github", "gitlab")

_ZERO_SHA = "0" * 40

# [SECURITY] path segments of a repo URL: owner / repo (GitLab allows nested
# groups, so 1..5 segments are accepted).
_SEG = r"[A-Za-z0-9_.\-]+"
_REPO_PATH_RE = re.compile(rf"^({_SEG})(/{_SEG}){{0,4}}$")
_BRANCH_RE = re.compile(r"^[A-Za-z0-9_.\-/]{1,100}$")


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def allowed_vcs_hosts() -> set:
    """Allowlisted VCS hostnames (lowercase). Configurable via env."""
    raw = os.environ.get("BRAIMSEC_VCS_HOSTS", "github.com,gitlab.com")
    return {h.strip().lower() for h in raw.split(",") if h.strip()}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


# ---------------------------------------------------------------------------
# Repo URL validation / normalization (strict SSRF)
# ---------------------------------------------------------------------------

def normalize_repo_url(url: str) -> str:
    """Canonical form: ``https://host/owner/repo`` (no .git, no trailing /).

    Raises ValueError on anything that is not a well-formed repo path.
    Does NOT do the DNS check (use :func:`validate_repo_url` for that).
    """
    if not isinstance(url, str) or not url.strip():
        raise ValueError("repo_url: required")
    parts = urlsplit(url.strip())
    if parts.scheme != "https":
        raise ValueError("repo_url must use https")
    if parts.username or parts.password:
        raise ValueError("repo_url must not contain credentials")
    if parts.port:
        raise ValueError("repo_url must not include a port")
    if parts.query or parts.fragment:
        raise ValueError("repo_url must not contain query or fragment")
    host = (parts.hostname or "").lower()
    if not host:
        raise ValueError("repo_url: missing host")
    path = (parts.path or "").rstrip("/")
    if path.endswith(".git"):
        path = path[:-4]
    if not _REPO_PATH_RE.match(path.lstrip("/")):
        raise ValueError("repo_url path must look like /owner/repo")
    return f"https://{host}/{path.lstrip('/')}"


def validate_repo_url(url: str) -> str:
    """Full validation: normalization + host allowlist + fail-closed DNS."""
    normalized = normalize_repo_url(url)
    host = urlsplit(normalized).hostname
    if host not in allowed_vcs_hosts():
        raise ValueError(f"repo_url host not allowed: {host}")
    try:
        _resolve_checked(host)
    except ValueError as e:
        # Transient DNS failure is tolerated (mirrors validate_webhook_url);
        # blocked/private ranges fail closed.
        if "does not resolve" in str(e):
            log.warning("vcs: DNS lookup failed for %s (transient, allowed)",
                        host)
        else:
            raise ValueError(f"repo_url: {e}")
    return normalized


def validate_branch(branch: str) -> str:
    if not isinstance(branch, str) or not _BRANCH_RE.match(branch or ""):
        raise ValueError("branch: 1-100 chars of [A-Za-z0-9_.-/]")
    return branch


# ---------------------------------------------------------------------------
# Webhook secrets
# ---------------------------------------------------------------------------

def generate_webhook_secret() -> str:
    return secrets.token_hex(32)


def hash_secret(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


# Fernet encryption-at-rest lives in secret_crypto (shared with the
# alert-channel and scan-webhook secrets); re-exported here because
# callers historically import it from vcs.
from secret_crypto import _fernet, decrypt_secret, encrypt_secret  # noqa: E402,F401


# GitHub personal access tokens accepted for PR comments: fine-grained
# (github_pat_...) or classic (ghp_...). The token is write-only at the API
# layer and is used solely to post comments — never for cloning.
_GITHUB_TOKEN_RE = re.compile(
    r"^(github_pat_[A-Za-z0-9_]{20,300}|ghp_[A-Za-z0-9]{20,100})$")


def validate_github_token(token) -> str:
    """Validate a GitHub PAT for PR comments; returns it stripped.

    Raises ValueError on empty/whitespace or a non-PAT shape.
    """
    if not isinstance(token, str) or not token.strip():
        raise ValueError("github_token: must be a non-empty GitHub PAT")
    t = token.strip()
    if not _GITHUB_TOKEN_RE.match(t):
        raise ValueError("github_token: must look like github_pat_... or "
                         "ghp_...")
    return t


# GitLab tokens accepted for MR comments: personal/project access tokens
# (glpat-...) or OAuth access tokens (shape varies). Write-only at the API
# layer, used solely for the Notes API — never for cloning.
_GITLAB_TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-]{20,300}$")


def validate_gitlab_token(token) -> str:
    """Validate a GitLab token for MR comments; returns it stripped."""
    if not isinstance(token, str) or not token.strip():
        raise ValueError("gitlab_token: must be a non-empty GitLab token")
    t = token.strip()
    if not _GITLAB_TOKEN_RE.match(t):
        raise ValueError("gitlab_token: unexpected token shape")
    return t


def verify_github_signature(raw_body: bytes, signature_header: str | None,
                            secret: str) -> bool:
    """Verify ``X-Hub-Signature-256: sha256=<hex>`` (constant-time)."""
    if not signature_header or not secret:
        return False
    if not signature_header.startswith("sha256="):
        return False
    try:
        provided = bytes.fromhex(signature_header[len("sha256="):])
    except ValueError:
        return False
    expected = hmac.new(secret.encode("utf-8"), raw_body,
                        hashlib.sha256).digest()
    return hmac.compare_digest(expected, provided)


def verify_gitlab_token(provided: str | None, secret_hash: str) -> bool:
    """Verify ``X-Gitlab-Token`` against the stored SHA-256 hash."""
    if not provided or not secret_hash:
        return False
    return hmac.compare_digest(hash_secret(provided), secret_hash)


# ---------------------------------------------------------------------------
# Push payload parsing (providers -> normalized dict)
# ---------------------------------------------------------------------------

def parse_github_push(payload: dict, event: str) -> dict | None:
    """Return None for ignorable events, else a normalized push dict.

    Normalized dict types: ``ping`` | ``push`` | ``pull_request`` | ``ignore``.

    ``pull_request`` is only produced for actions that change the PR head
    (opened/synchronize/reopened); all other PR actions return None.
    """
    if event == "pull_request":
        return _parse_github_pull_request(payload)
    if event == "ping":
        repo = payload.get("repository") or {}
        return {"type": "ping",
                "clone_url": repo.get("clone_url") or ""}
    if event != "push":
        return None
    repo = payload.get("repository") or {}
    ref = payload.get("ref") or ""
    after = payload.get("after") or ""
    if payload.get("deleted") or after == _ZERO_SHA:
        return {"type": "ignore", "reason": "branch deleted"}
    if not ref.startswith("refs/heads/"):
        return {"type": "ignore", "reason": "not a branch push"}
    branch = ref[len("refs/heads/"):]
    if not after or len(after) != 40:
        return {"type": "ignore", "reason": "missing commit sha"}
    return {
        "type": "push",
        "full_name": repo.get("full_name") or "",
        "clone_url": repo.get("clone_url") or "",
        "branch": branch,
        "sha": after,
    }


def _parse_github_pull_request(payload: dict) -> dict | None:
    """Normalize a GitHub ``pull_request`` webhook event.

    Returns None for actions that do not change the PR head (closed,
    labeled, ...); callers treat those as safely ignorable noise.
    """
    if payload.get("action") not in ("opened", "synchronize", "reopened"):
        return None
    pr = payload.get("pull_request") or {}
    repo = payload.get("repository") or {}
    head = pr.get("head") or {}
    base = pr.get("base") or {}
    head_sha = head.get("sha") or ""
    pr_number = pr.get("number")
    if not pr_number:
        return {"type": "ignore", "reason": "missing PR number"}
    if not head_sha or len(head_sha) != 40:
        return {"type": "ignore", "reason": "missing head sha"}
    return {
        "type": "pull_request",
        "full_name": repo.get("full_name") or "",
        "clone_url": repo.get("clone_url") or "",
        "pr_number": pr_number,
        "head_sha": head_sha,
        "head_ref": head.get("ref") or "",
        "head_clone_url": (head.get("repo") or {}).get("clone_url") or "",
        "base_ref": base.get("ref") or "",
    }


def parse_gitlab_push(payload: dict, event_header: str | None) -> dict | None:
    """Same contract as :func:`parse_github_push` for GitLab.

    Merge Request Hooks normalize to the same ``pull_request`` dict shape
    GitHub produces (``pr_number`` carries the MR iid), so the receiver,
    ingest and dedup paths are shared.
    """
    if (event_header == "Merge Request Hook"
            or payload.get("object_kind") == "merge_request"):
        return _parse_gitlab_merge_request(payload)
    if event_header != "Push Hook" or payload.get("object_kind") != "push":
        return None
    ref = payload.get("ref") or ""
    after = payload.get("after") or payload.get("checkout_sha") or ""
    if after == _ZERO_SHA:
        return {"type": "ignore", "reason": "branch deleted"}
    if not ref.startswith("refs/heads/"):
        return {"type": "ignore", "reason": "not a branch push"}
    branch = ref[len("refs/heads/"):]
    if not after or len(after) != 40:
        return {"type": "ignore", "reason": "missing commit sha"}
    project = payload.get("project") or {}
    return {
        "type": "push",
        "full_name": project.get("path_with_namespace") or "",
        "clone_url": project.get("git_http_url") or "",
        "branch": branch,
        "sha": after,
    }


def _parse_gitlab_merge_request(payload: dict) -> dict | None:
    """Normalize a GitLab ``merge_request`` webhook event.

    Only actions that change the MR head (open/reopen/update) produce a
    scan; close/merge/approve/... return None (ignorable noise), mirroring
    the GitHub pull_request actions.
    """
    attrs = payload.get("object_attributes") or {}
    if attrs.get("action") not in ("open", "reopen", "update"):
        return None
    project = payload.get("project") or {}
    source = attrs.get("source") or {}
    iid = attrs.get("iid")
    if not iid:
        return {"type": "ignore", "reason": "missing MR iid"}
    head_sha = (attrs.get("last_commit") or {}).get("id") or ""
    if not head_sha or len(head_sha) != 40:
        return {"type": "ignore", "reason": "missing head sha"}
    return {
        "type": "pull_request",
        "full_name": project.get("path_with_namespace") or "",
        "clone_url": project.get("git_http_url") or "",
        "pr_number": iid,
        "head_sha": head_sha,
        "head_ref": attrs.get("source_branch") or "",
        "head_clone_url": (source.get("git_http_url")
                           or project.get("git_http_url") or ""),
        "base_ref": attrs.get("target_branch") or "",
    }


def find_repos(provider: str, clone_url: str) -> list:
    """All registered repos matching a provider clone URL (any org).

    Returns [] for unknown repos or unparseable URLs. The caller must still
    verify the webhook signature — the first row whose secret verifies wins,
    so the same public repo can be registered by several orgs.
    """
    try:
        normalized = normalize_repo_url(clone_url)
    except ValueError:
        return []
    db = get_db()
    try:
        rows = db.execute(
            "SELECT * FROM vcs_repos WHERE provider=? AND repo_url=?"
            " ORDER BY created_at",
            (provider, normalized)).fetchall()
        return [dict(r) for r in rows]
    finally:
        db.close()


def find_repo(provider: str, clone_url: str) -> dict | None:
    """First matching repo, or None (see :func:`find_repos`)."""
    repos = find_repos(provider, clone_url)
    return repos[0] if repos else None


def scan_exists_for_commit(repo_id: str, sha: str) -> bool:
    db = get_db()
    try:
        row = db.execute(
            "SELECT 1 FROM scans WHERE vcs_repo_id=? AND commit_sha=? LIMIT 1",
            (repo_id, sha)).fetchone()
        return row is not None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Cloning (public repos, shallow, fail loudly)
# ---------------------------------------------------------------------------

def clone_repo(repo_url: str, branch: str, sha: str, dest_dir: str,
               timeout: int = 300) -> str:
    """Shallow-clone ``branch`` then checkout ``sha``. Returns the real sha.

    Raises RuntimeError on any failure (no silent partial checkouts).
    """
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    os.makedirs(dest_dir, exist_ok=True)
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch,
             "--single-branch", repo_url, dest_dir],
            check=True, capture_output=True, text=True, timeout=timeout,
            env=env)
        out = subprocess.run(
            ["git", "-C", dest_dir, "fetch", "--depth", "1", "origin", sha],
            check=True, capture_output=True, text=True, timeout=timeout,
            env=env)
        subprocess.run(
            ["git", "-C", dest_dir, "checkout", sha],
            check=True, capture_output=True, text=True, timeout=timeout,
            env=env)
        rev = subprocess.run(
            ["git", "-C", dest_dir, "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True, timeout=60,
            env=env)
        actual = rev.stdout.strip()
        if not re.fullmatch(r"[0-9a-f]{40}", actual):
            raise RuntimeError(f"unexpected rev-parse output: {actual!r}")
        return actual
    except FileNotFoundError:
        raise RuntimeError("git binary not found on this host")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"git clone/fetch timed out after {timeout}s")
    except subprocess.CalledProcessError as e:
        # Never leak tokens: clone_url is validated token-free, but the
        # remote may still echo sensitive data — keep the tail short.
        tail = (e.stderr or e.stdout or "")[-300:]
        raise RuntimeError(f"git failed (rc={e.returncode}): {tail}")


# Trial clones are capped so a huge public repo cannot fill the disk.
TRIAL_CLONE_MAX_BYTES = 200 * 1024 * 1024


def clone_public_repo(repo_url: str, dest_dir: str,
                      timeout: int = 120) -> str:
    """Shallow-clone a public repo's default branch. Returns HEAD sha.

    For the anonymous trial flow, where no branch/sha is known up front
    (unlike :func:`clone_repo`, which serves verified push webhooks).
    Raises RuntimeError on any failure, including an oversized clone.
    """
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0")
    os.makedirs(dest_dir, exist_ok=True)
    try:
        subprocess.run(
            ["git", "clone", "--depth", "1", "--single-branch",
             repo_url, dest_dir],
            check=True, capture_output=True, text=True, timeout=timeout,
            env=env)
        rev = subprocess.run(
            ["git", "-C", dest_dir, "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True, timeout=60,
            env=env)
        actual = rev.stdout.strip()
        if not re.fullmatch(r"[0-9a-f]{40}", actual):
            raise RuntimeError(f"unexpected rev-parse output: {actual!r}")
    except FileNotFoundError:
        raise RuntimeError("git binary not found on this host")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"git clone timed out after {timeout}s")
    except subprocess.CalledProcessError as e:
        tail = (e.stderr or e.stdout or "")[-300:]
        raise RuntimeError(f"git failed (rc={e.returncode}): {tail}")
    total = 0
    for root, _dirs, files in os.walk(dest_dir):
        for name in files:
            try:
                total += os.path.getsize(os.path.join(root, name))
            except OSError:
                pass
            if total > TRIAL_CLONE_MAX_BYTES:
                raise RuntimeError(
                    "repository too large for a trial scan "
                    f"(> {TRIAL_CLONE_MAX_BYTES // (1024 * 1024)} MB)")
    return actual


# ---------------------------------------------------------------------------
# Ingest: verified push -> scan
# ---------------------------------------------------------------------------

def _set_repo_error(repo_id: str, message: str | None):
    db = get_db()
    try:
        db.execute("UPDATE vcs_repos SET last_error=? WHERE id=?",
                   (message, repo_id))
        db.commit()
    finally:
        db.close()


def _ingest_vcs_push(repo_id: str, sha: str, pr_number: int | None = None,
                     clone_url: str | None = None,
                     head_ref: str | None = None) -> dict:
    """Clone the pushed commit and create a scan. Safe to run in a worker.

    PR-triggered ingests pass ``pr_number`` plus the PR head's ``clone_url``
    (which may be a fork — public repos only, same as direct pushes) and its
    ``head_ref`` branch; the scan is then recorded in ``pr_scans`` so the
    terminal hook can post/update the PR comment.

    Returns a small result dict; never raises for business failures (quota,
    clone errors) — those are recorded on the repo row. Unexpected crashes
    still propagate so the task layer can see them.
    """
    from main import _new_scan, scan_clone_root  # noqa: E402  (deferred: main imports vcs)
    from fastapi import HTTPException  # noqa: E402

    db = get_db()
    try:
        row = db.execute("SELECT * FROM vcs_repos WHERE id=?",
                         (repo_id,)).fetchone()
        repo = dict(row) if row else None
    finally:
        db.close()
    if not repo:
        return {"ingested": False, "reason": "repo not found"}
    if not repo["enabled"]:
        return {"ingested": False, "reason": "repo disabled"}
    if scan_exists_for_commit(repo_id, sha):
        return {"ingested": False, "reason": "duplicate commit"}

    # PR head source: may be a fork of the registered repo. It goes through
    # the same strict public-URL validation as registrations (https, no
    # credentials, allowlisted host, fail-closed DNS) — and is only ever
    # used for cloning, never to carry secrets.
    effective_url = repo["repo_url"]
    effective_branch = repo["branch"]
    if clone_url:
        try:
            effective_url = validate_repo_url(clone_url)
        except ValueError as e:
            _set_repo_error(repo_id, f"invalid PR head url: {e}")
            return {"ingested": False, "reason": "invalid PR head url"}
        effective_branch = head_ref or repo["branch"]

    # Under HOST_DATA_DIR/uploads in production (scan_clone_root): the
    # scan-runner only mounts targets from uploads/, so a clone under
    # SCAN_ROOT ($HOST_DATA_DIR/scans) is rejected with HTTP 400
    # "target_dir outside uploads dir" and the push scan never runs.
    workdir = os.path.join(scan_clone_root(), "vcs", repo_id, sha[:12])
    shutil.rmtree(workdir, ignore_errors=True)
    os.makedirs(workdir, exist_ok=True)
    dest = os.path.join(workdir, "src")
    try:
        actual_sha = clone_repo(effective_url, effective_branch, sha, dest)
    except RuntimeError as e:
        log.warning("vcs ingest: clone failed for %s: %s", repo["full_name"],
                    e)
        _set_repo_error(repo_id, f"clone failed: {e}")
        shutil.rmtree(workdir, ignore_errors=True)
        return {"ingested": False, "reason": "clone failed"}

    if scan_exists_for_commit(repo_id, actual_sha):
        shutil.rmtree(workdir, ignore_errors=True)
        return {"ingested": False, "reason": "duplicate commit"}

    # Pre-generate the scan id and link it BEFORE enqueueing, so the worker's
    # terminal hook (evaluate_vcs_alerts via repo.last_scan_id) resolves it.
    # Mirrors the scheduled-scan pattern.
    scan_id = uuid.uuid4().hex[:12]
    db = get_db()
    try:
        db.execute(
            "UPDATE vcs_repos SET prev_scan_id=last_scan_id,"
            " last_scan_id=?, last_scan_at=?, last_error=NULL WHERE id=?",
            (scan_id, _now_iso(), repo_id))
        if pr_number is not None:
            db.execute(
                "INSERT OR REPLACE INTO pr_scans (scan_id, repo_id, pr_number,"
                " head_sha, comment_id, created_at)"
                " VALUES (?,?,?,?,NULL,?)",
                (scan_id, repo_id, pr_number, actual_sha, _now_iso()))
        db.commit()
    finally:
        db.close()

    if pr_number is not None:
        target_name = f"{repo['full_name']}#pr{pr_number}@{actual_sha[:8]}"
    else:
        target_name = f"{repo['full_name']}@{actual_sha[:8]}"
    try:
        _new_scan(repo["org_id"], target_name, dest, workdir, None,
                  baseline_scan_id=None, project_id=repo["project_id"],
                  scan_id=scan_id, vcs_repo_id=repo_id,
                  commit_sha=actual_sha)
    except HTTPException as e:
        if e.status_code == 402:
            db = get_db()
            try:
                db.execute(
                    "UPDATE vcs_repos SET prev_scan_id=last_scan_id,"
                    " last_scan_id=NULL, last_error=? WHERE id=?",
                    ("quota exceeded (402)", repo_id))
                db.commit()
            finally:
                db.close()
            shutil.rmtree(workdir, ignore_errors=True)
            return {"ingested": False, "reason": "quota exceeded"}
        # 503 (engines unavailable): the scan row exists as failed — run the
        # alert evaluation now, like scheduled scans do.
        _set_repo_error(repo_id, f"scan failed: {e.detail}")
        try:
            evaluate_vcs_alerts(scan_id)
        except Exception:  # noqa: BLE001 - alerting must not mask ingest
            log.exception("vcs ingest: alert evaluation failed")
        return {"ingested": False, "reason": f"scan error: {e.detail}"}

    from audit import log_event  # noqa: E402
    log_event(repo["org_id"], "system", "vcs.scan.created",
              "scan", scan_id,
              {"repo_id": repo_id, "commit": actual_sha[:12]})
    return {"ingested": True, "scan_id": scan_id, "commit": actual_sha}


# ---------------------------------------------------------------------------
# Alerts for VCS scans (new findings vs previous VCS scan)
# ---------------------------------------------------------------------------

def build_vcs_alert_payload(repo: dict, scan: dict,
                            new_findings: list[dict]) -> dict:
    sev_rank = {"note": 0, "warning": 1, "error": 2}
    highest = max(new_findings, key=lambda f: sev_rank.get(f["severity"], 0))
    top = sorted(new_findings,
                 key=lambda f: sev_rank.get(f["severity"], 0),
                 reverse=True)[:10]
    lines = [f"• [{f['severity']}] {f['rule_id']} — {f['file']}:{f['line']}"
             for f in top]
    more = (f"\n…و{len(new_findings) - len(top)} أخرى"
            if len(new_findings) > len(top) else "")
    text = (f"🔔 BraimSec: نتائج جديدة في المستودع "
            f"'{repo['full_name']}' (فرع {repo['branch']}, "
            f"commit {(scan.get('commit_sha') or '')[:8]}): "
            f"{len(new_findings)} نتيجة جديدة\n" + "\n".join(lines) + more)
    payload = {
        "event": "vcs.alert",
        "text": text,
        "content": text,
        "vcs_repo_id": repo["id"],
        "repo": repo["full_name"],
        "branch": repo["branch"],
        "commit": scan.get("commit_sha"),
        "scan_id": scan["id"],
        "new_count": len(new_findings),
        "highest_severity": highest["severity"],
        "findings": [
            {"tool": f["tool"], "rule_id": f["rule_id"],
             "severity": f["severity"], "file": f["file"],
             "line": f["line"], "message": f["message"][:300]}
            for f in top
        ],
    }
    return payload


def _claim_vcs_failure_alert(db, repo: dict, scan: dict) -> bool:
    """Anti-spam claim for vcs.failed alerts. True = alert now.

    A broken platform path fails EVERY push scan the same way, and a
    burst of pushes (e.g. a file-by-file API push = one commit each)
    then sends one identical failure email per scan — 16 landed within
    minutes on 2026-12-21. So identical failures (same repo, same
    error text) alert at most once per cooldown
    (BRAIMSEC_VCS_FAIL_ALERT_COOLDOWN_S, default 1800s, 0 disables).
    A *different* error for the same repo still alerts immediately.

    The claim is stamped BEFORE sending (atomic upsert guarded by the
    cooldown window) so concurrent workers finishing a burst cannot
    all pass a check-then-send race. Trade-off: if delivery itself
    fails, the repeat is suppressed until the cooldown expires; the
    failed delivery is still recorded in notifications. Fail-open on
    DB trouble: one extra alert beats a silently missed failure.
    """
    try:
        cooldown = int(os.environ.get(
            "BRAIMSEC_VCS_FAIL_ALERT_COOLDOWN_S", "1800"))
    except ValueError:
        cooldown = 1800
    if cooldown <= 0:
        return True
    err_key = hashlib.sha256(
        (scan.get("error") or "").encode()).hexdigest()[:16]
    event = f"vcs.failed:{repo['id']}:{err_key}"
    now = datetime.now(timezone.utc)
    cutoff = datetime.fromtimestamp(
        now.timestamp() - cooldown, tz=timezone.utc).isoformat()
    try:
        db.execute(
            "CREATE TABLE IF NOT EXISTS owner_alert_throttle ("
            "event TEXT PRIMARY KEY, last_sent_at TEXT NOT NULL)")
        cur = db.execute(
            "INSERT INTO owner_alert_throttle(event, last_sent_at)"
            " VALUES(?,?) ON CONFLICT(event) DO UPDATE SET"
            " last_sent_at=excluded.last_sent_at"
            " WHERE owner_alert_throttle.last_sent_at<=?",
            (event, now.isoformat(), cutoff))
        db.commit()
        return cur.rowcount > 0
    except Exception:  # noqa: BLE001 - fail-open, see docstring
        log.exception("vcs failure-alert throttle check failed")
        return True


def _alert_vcs_failure(db, repo: dict, scan: dict) -> dict:
    """A failed VCS scan means blind monitoring: say so, loudly."""
    if not _claim_vcs_failure_alert(db, repo, scan):
        return {"alerted": False, "event": "vcs.failed",
                "reason": "throttled: identical failure already alerted"}
    payload = {
        "event": "vcs.failed",
        "text": (f"⚠️ BraimSec: فشل فحص المستودع '{repo['full_name']}' "
                 f"(فرع {repo['branch']}) — {(scan['error'] or 'unknown error')[:200]}"),
        "vcs_repo_id": repo["id"],
        "repo": repo["full_name"],
        "scan_id": scan["id"],
        "error": (scan["error"] or "")[:500],
    }
    payload["content"] = payload["text"]
    webhook_url = repo["webhook_url"] or ""
    email_out = _send_email_alerts(
        db, org_id=repo["org_id"], schedule_id=None, vcs_repo_id=repo["id"],
        scan_id=scan["id"], event="vcs.failed", severity="error",
        new_count=0, heading=f"المستودع {repo['full_name']}",
        subheading=(f"فرع {repo['branch']} — "
                    f"{(scan['error'] or 'unknown error')[:200]}"),
        findings=[])
    telegram_out = _send_telegram_alerts(
        db, org_id=repo["org_id"], schedule_id=None, vcs_repo_id=repo["id"],
        scan_id=scan["id"], event="vcs.failed", severity="error",
        new_count=0, heading=f"المستودع {repo['full_name']}",
        subheading=(f"فرع {repo['branch']} — "
                    f"{(scan['error'] or 'unknown error')[:200]}"),
        findings=[])
    if webhook_url:
        ok, attempts, code, err = send_alert(webhook_url, payload, org_id=repo["org_id"])
        db.execute(
            "INSERT INTO notifications (org_id, schedule_id, vcs_repo_id, scan_id,"
            " event, severity, new_count, webhook_url, channel, status, attempts,"
            " response_code, error, payload, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (repo["org_id"], None, repo["id"], scan["id"], "vcs.failed",
             "error", 0, webhook_url, "webhook", "sent" if ok else "failed",
             attempts, code, err, json.dumps(payload, ensure_ascii=False),
             _now_iso()))
        db.commit()
    else:
        ok, err = False, None
    emailed = bool(email_out.get("emailed"))
    telegrammed = bool(telegram_out.get("telegrammed"))
    return {"alerted": bool(ok) or emailed or telegrammed,
            "event": "vcs.failed",
            "error": err, "email": email_out, "telegram": telegram_out}


def evaluate_vcs_alerts(scan_id: str) -> dict:
    """Diff a finished VCS scan against the previous one and alert on new.

    Called from the scan terminal hook (tasks.py) and from the ingest path
    on 503. Mirrors ``evaluate_schedule_alerts``.
    """
    db = get_db()
    try:
        row = db.execute("SELECT * FROM scans WHERE id=?",
                         (scan_id,)).fetchone()
        if not row or not row["vcs_repo_id"]:
            return {"alerted": False, "reason": "not a vcs scan"}
        scan = dict(row)
        rrow = db.execute("SELECT * FROM vcs_repos WHERE id=?",
                          (scan["vcs_repo_id"],)).fetchone()
        if not rrow:
            return {"alerted": False, "reason": "repo gone"}
        repo = dict(rrow)
        if not repo["enabled"]:
            return {"alerted": False, "reason": "repo disabled"}
        if scan["status"] == "failed":
            return _alert_vcs_failure(db, repo, scan)
        if scan["status"] != "done":
            return {"alerted": False, "reason": f"status={scan['status']}"}
        prev_id = repo.get("prev_scan_id")
        if not prev_id:
            return {"alerted": False, "reason": "first run: baseline set"}
        old_fps = {finding_fingerprint(f["tool"], f["rule_id"], f["file"],
                                       f["message"])
                   for f in _scan_findings(db, prev_id)}
        threshold = SEVERITY_ORDER.get(repo.get("alert_severity",
                                               "warning"), 1)
        suppressed = _suppressed_fps(db, repo["org_id"])
        new_findings = [
            f for f in _scan_findings(db, scan_id)
            if finding_fingerprint(f["tool"], f["rule_id"], f["file"],
                                   f["message"]) not in old_fps
            and finding_fingerprint(f["tool"], f["rule_id"], f["file"],
                                    f["message"]) not in suppressed
            and SEVERITY_ORDER.get(f["severity"], 0) >= threshold
        ]
        if not new_findings:
            return {"alerted": False, "reason": "no new findings >= threshold"}
        payload = build_vcs_alert_payload(repo, scan, new_findings)
        webhook_url = repo["webhook_url"] or ""
        email_out = _send_email_alerts(
            db, org_id=repo["org_id"], schedule_id=None, vcs_repo_id=repo["id"],
            scan_id=scan_id, event="vcs.alert",
            severity=payload["highest_severity"],
            new_count=len(new_findings),
            heading=f"المستودع {repo['full_name']}",
            subheading=(f"فرع {repo['branch']} — "
                        f"commit {(scan.get('commit_sha') or '')[:8]}"),
            findings=[{"severity": f["severity"], "rule_id": f["rule_id"],
                       "file": f["file"], "line": f["line"],
                       "message": f["message"]} for f in new_findings])
        telegram_out = _send_telegram_alerts(
            db, org_id=repo["org_id"], schedule_id=None, vcs_repo_id=repo["id"],
            scan_id=scan_id, event="vcs.alert",
            severity=payload["highest_severity"],
            new_count=len(new_findings),
            heading=f"المستودع {repo['full_name']}",
            subheading=(f"فرع {repo['branch']} — "
                        f"commit {(scan.get('commit_sha') or '')[:8]}"),
            findings=[{"severity": f["severity"], "rule_id": f["rule_id"],
                       "file": f["file"], "line": f["line"],
                       "message": f["message"]} for f in new_findings])
        if webhook_url:
            ok, attempts, code, err = send_alert(webhook_url, payload, org_id=repo["org_id"])
            db.execute(
                "INSERT INTO notifications (org_id, schedule_id, vcs_repo_id,"
                " scan_id, event, severity, new_count, webhook_url, channel,"
                " status, attempts, response_code, error, payload, created_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (repo["org_id"], None, repo["id"], scan_id, "vcs.alert",
                 payload["highest_severity"], len(new_findings),
                 webhook_url, "webhook", "sent" if ok else "failed", attempts,
                 code, err, json.dumps(payload, ensure_ascii=False),
                 _now_iso()))
            db.commit()
        else:
            # Email-only repo: no webhook configured, nothing to send/record.
            ok, attempts, err = False, 0, None
        emailed = bool(email_out.get("emailed"))
        telegrammed = bool(telegram_out.get("telegrammed"))
        return {"alerted": bool(ok) or emailed or telegrammed,
                "new_count": len(new_findings), "attempts": attempts,
                "error": err, "email": email_out, "telegram": telegram_out}
    finally:
        db.close()
