"""GitLab merge-request scan comments (mirror of ``github_pr.py``).

When a merge request targets the watched branch, the MR head commit is
scanned like a push and the result is posted as a note on the MR thread.
The note body starts with the shared ``PR_COMMENT_MARKER`` so later pushes
to the same MR find and update the same note instead of spamming.

Token source, in order: a per-repo ``gitlab_token`` (write-only, Fernet-
encrypted in ``vcs_repos.gitlab_token_enc``), else the org's OAuth
connection token (``vcs_oauth.connection_token``). The token is used
solely for the Notes API; cloning always uses the public repo URL.

The project id comes from ``vcs_repos.provider_repo_id`` when the repo was
connected through OAuth; for manually registered repos it is resolved via
``GET /projects/:id`` with the URL-encoded full path. ``urlopen`` is a
module-level name so tests monkeypatch it. The token never appears in a
log line or an error string.
"""
from __future__ import annotations

import json
import logging
import time
from urllib.parse import quote
from urllib.request import Request, urlopen

from database import get_db
from github_pr import PR_COMMENT_MARKER, build_pr_comment

log = logging.getLogger("braimsec.gitlab_mr")

_GL_API = "https://gitlab.com/api/v4"
_MR_TIMEOUT_S = 20.0
_MR_MAX_FINDINGS = 10
_MR_ATTEMPTS = 2
_SEV_RANK = {"note": 0, "warning": 1, "error": 2}


def _gl_json(method: str, url: str, token: str,
             payload: dict | None = None) -> dict | list:
    data = json.dumps(payload).encode("utf-8") if payload is not None else None
    headers = {
        "Authorization": f"Bearer {token}",
        "Accept": "application/json",
        "User-Agent": "braimsec-mr-scan/1.0",
    }
    if data is not None:
        headers["Content-Type"] = "application/json"
    req = Request(url, data=data, headers=headers, method=method)
    with urlopen(req, timeout=_MR_TIMEOUT_S) as resp:
        raw = (resp.read() or b"").decode("utf-8", "replace")
    try:
        return json.loads(raw) if raw.strip() else {}
    except ValueError:
        return {}


def resolve_project_id(token: str, repo: dict) -> str:
    """Provider project id for the repo (stored, else API lookup)."""
    stored = repo.get("provider_repo_id")
    if stored:
        return str(stored)
    encoded = quote(repo["full_name"], safe="")
    out = _gl_json("GET", f"{_GL_API}/projects/{encoded}", token)
    pid = str((out or {}).get("id") or "")
    if not pid:
        raise RuntimeError("gitlab project lookup failed")
    return pid


def post_or_update_mr_note(token: str, project_id: str, mr_iid: int,
                           markdown: str) -> int:
    """Post the scan note, or update the existing marker note.

    Returns the note id. Retries once on transient errors; the raised
    message never contains the token.
    """
    pid = quote(str(project_id), safe="")
    notes_url = (f"{_GL_API}/projects/{pid}/merge_requests/{mr_iid}"
                 f"/notes?per_page=100")
    last_err = None
    for attempt in range(1, _MR_ATTEMPTS + 1):
        try:
            notes = _gl_json("GET", notes_url, token) or []
            existing = next(
                (n for n in notes if isinstance(n, dict)
                 and PR_COMMENT_MARKER in str(n.get("body") or "")
                 and not n.get("system")), None)
            if existing:
                url = (f"{_GL_API}/projects/{pid}/merge_requests/"
                       f"{mr_iid}/notes/{existing['id']}")
                out = _gl_json("PUT", url, token, {"body": markdown})
                note_id = int(out.get("id") or existing["id"])
                log.info("gitlab_mr: updated note %s on project %s !%s",
                         note_id, project_id, mr_iid)
                return note_id
            out = _gl_json("POST", notes_url, token, {"body": markdown})
            note_id = int(out["id"])
            log.info("gitlab_mr: posted note %s on project %s !%s",
                     note_id, project_id, mr_iid)
            return note_id
        except Exception as e:  # noqa: BLE001 - retry once, token never logged
            last_err = f"{type(e).__name__}: {str(e)[:150]}"
            log.warning("gitlab_mr: attempt %d failed for project %s !%s: %s",
                        attempt, project_id, mr_iid, last_err)
            time.sleep(2 ** attempt)
    raise RuntimeError(f"gitlab note failed: {last_err}")


def maybe_post_mr_comment(scan_id: str) -> dict:
    """Post/update the MR note for a finished MR-triggered scan.

    No-op unless a ``pr_scans`` row exists for a GitLab repo, a token is
    available (per-repo or OAuth connection) and the scan is terminal.
    Never raises — alerting must not break scan completion.
    """
    try:
        return _maybe_post_mr_comment(scan_id)
    except Exception as e:  # noqa: BLE001
        log.exception("gitlab_mr: failed for scan %s", scan_id)
        return {"posted": False,
                "reason": f"internal error: {type(e).__name__}"}


def _maybe_post_mr_comment(scan_id: str) -> dict:
    db = get_db()
    try:
        pr = db.execute("SELECT * FROM pr_scans WHERE scan_id=?",
                        (scan_id,)).fetchone()
        if not pr:
            return {"posted": False, "reason": "not an MR scan"}
        pr = dict(pr)
        repo = db.execute("SELECT * FROM vcs_repos WHERE id=?",
                          (pr["repo_id"],)).fetchone()
        if not repo:
            return {"posted": False, "reason": "repo gone"}
        repo = dict(repo)
        if repo["provider"] != "gitlab":
            return {"posted": False, "reason": "not a gitlab repo"}
        scan = db.execute("SELECT * FROM scans WHERE id=?",
                          (scan_id,)).fetchone()
        if not scan:
            return {"posted": False, "reason": "scan gone"}
        scan = dict(scan)
        if scan["status"] not in ("done", "failed"):
            return {"posted": False, "reason": f"status={scan['status']}"}
        summary_rows = db.execute(
            "SELECT severity, COUNT(*) c FROM findings WHERE scan_id=?"
            " GROUP BY severity", (scan_id,)).fetchall()
        severity_summary = {r["severity"]: r["c"] for r in summary_rows}
        finding_rows = db.execute(
            "SELECT tool, rule_id, severity, message, file, line"
            " FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
        top = sorted((dict(f) for f in finding_rows),
                     key=lambda f: _SEV_RANK.get(f["severity"], 0),
                     reverse=True)[:_MR_MAX_FINDINGS]
        total = sum(severity_summary.values())
    finally:
        db.close()

    token = None
    enc = repo.get("gitlab_token_enc")
    if enc:
        from vcs import decrypt_secret  # deferred: import graph
        try:
            token = decrypt_secret(enc)
        except Exception:  # noqa: BLE001
            log.warning("gitlab_mr: stored token undecryptable for repo %s",
                        pr["repo_id"])
            return {"posted": False, "reason": "token undecryptable"}
    if not token:
        from vcs_oauth import connection_token  # deferred
        token = connection_token(repo["org_id"], "gitlab")
    if not token:
        return {"posted": False, "reason": "no gitlab token"}

    if scan["status"] == "failed":
        markdown = build_pr_comment(repo["full_name"], pr["pr_number"],
                                    pr["head_sha"], {}, [], 0,
                                    failed=True, error=scan.get("error"))
    else:
        markdown = build_pr_comment(repo["full_name"], pr["pr_number"],
                                    pr["head_sha"], severity_summary, top,
                                    total)
    try:
        project_id = resolve_project_id(token, repo)
        note_id = post_or_update_mr_note(token, project_id,
                                         pr["pr_number"], markdown)
    except Exception as e:  # noqa: BLE001 - best effort by design
        log.warning("gitlab_mr: post failed for %s !%s: %s",
                    repo["full_name"], pr["pr_number"],
                    f"{type(e).__name__}: {str(e)[:150]}")
        return {"posted": False, "reason": "post failed"}
    db = get_db()
    try:
        db.execute("UPDATE pr_scans SET comment_id=? WHERE scan_id=?",
                   (note_id, scan_id))
        db.commit()
    finally:
        db.close()
    return {"posted": True, "comment_id": note_id, "mr": pr["pr_number"]}
