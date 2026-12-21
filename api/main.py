"""
BraimSec API (prototype v0.1.0)
------------------------------
REST API for the vulnerability scanning platform.

Endpoints:
    POST /api/scans            start a scan (target_path or uploaded zip)
    GET  /api/scans            list all scans
    GET  /api/scans/{id}       scan status + severity summary
    GET  /api/scans/{id}/results   findings list
    GET  /api/scans/{id}/sarif     SARIF 2.1.0 report
"""
import os
import csv
import io
import json
import logging
import secrets
import shutil
import sqlite3
import sys
import tempfile
import time
import urllib.parse
import uuid
import zipfile
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone

from fastapi import BackgroundTasks, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address

from database import get_db, init_db
from audit import (archive_events, list_archives, log_event, read_events,  # noqa: E402
                   verify_archive)


def _audit(request: Request, action: str, resource_type: str = "",
           resource_id: str = "", detail: dict | None = None):
    """Write one audit-trail record for the caller's org and API key.

    Fail-closed: if the audit write fails, the API action fails too.
    An enterprise audit trail that silently drops records is worse than
    a 500 — a CISO must be able to trust that every recorded action
    really happened and every action really got recorded.
    """
    try:
        ip = request.client.host if request.client else ""
    except Exception:  # noqa: BLE001 - defensive: client info is best-effort
        ip = ""
    log_event(request.state.org_id, getattr(request.state, "actor", ""),
              action, resource_type, str(resource_id), detail or {}, ip)


def require_role(request: Request, minimum: str):
    """Enforce RBAC: the caller's key role must rank at or above ``minimum``.

    Raises 403 otherwise. Roles: viewer < member < admin < owner.
    """
    role = getattr(request.state, "role", "viewer")
    if role_rank(role) < role_rank(minimum):
        raise HTTPException(
            403, f"Requires '{minimum}' role or higher (this key: '{role}')")
    return role


def require_org_scope(request: Request):
    """Org-level surfaces (billing, audit trail) reject project-scoped keys.

    A key scoped to project P must not see the org's billing or the
    audit trail of other projects.
    """
    if getattr(request.state, "project_id", None):
        raise HTTPException(
            403, "Project-scoped keys cannot access org-level resources")


def require_plan_feature(request: Request, feature: str, label: str):
    """Enforce a catalog feature gate (billing.SEED_PLANS ``features``).

    The owner org (master key / dashboard session) is never gated: it is
    the operator's own org, and its legacy 'team' plan predates some
    catalog features. Everyone else is judged by ``effective_plan`` —
    so a 7-day Pro trial gets exactly Pro's features, and an expired
    subscription falls back to Free's. Raises 402 with a clear upgrade
    message, matching the quota-exceeded responses.
    """
    org_id = getattr(request.state, "org_id", None)
    if org_id == OWNER_ORG_ID:
        return
    plan = effective_plan(org_id)
    if feature not in (plan.get("features") or []):
        raise HTTPException(
            402,
            f"{label} is not included in your current plan "
            f"({plan.get('name') or plan.get('plan_id')}). "
            "Upgrade your plan to use it.")


def require_webhooks_feature(request: Request, webhook_url):
    """Gate configuring an outgoing alert webhook (catalog: Pro+).

    Only a non-empty URL is gated: clearing a webhook, or creating a
    schedule/repo/monitor without one (email/Telegram alerts), stays
    available on every plan.
    """
    if webhook_url and str(webhook_url).strip():
        require_plan_feature(request, "webhooks", "Webhook alerts")


def _scan_scope(request: Request, alias: str = "s"):
    """SQL predicate + params restricting scans to the caller's visibility.

    Org-wide keys see the whole org; project-scoped keys see only their
    own project's scans (including unscoped legacy scans? No — a scoped
    key sees ONLY its project; legacy NULL-project scans stay visible
    to org-wide keys only).
    """
    pid = getattr(request.state, "project_id", None)
    prefix = f"{alias}." if alias else ""
    if pid:
        return f"{prefix}org_id=? AND {prefix}project_id=?", \
            [request.state.org_id, pid]
    return f"{prefix}org_id=?", [request.state.org_id]
from billing import (  # noqa: E402
    OWNER_ORG_ID, ROLES, cancel_subscription, consume_scan, create_org,
    create_project, delete_project, effective_plan, ensure_owner_org,
    ensure_subscription, get_subscription, list_plans, list_projects,
    provision_key, quota_check, quota_status, record_usage,
    delete_org_data, revoke_key, role_rank, rotate_key, run_expiry,
    resume_subscription, seed_plans, set_subscription_plan, start_trial,
    trial_days_remaining,
    usage_count, verify_key,
)
import nowpayments_pay as nowpay  # noqa: E402
import paddle_pay as paddlepay  # noqa: E402
import whop_pay as whoppay  # noqa: E402
import invoices as invoicesmod  # noqa: E402
import dodo_pay as dodopay  # noqa: E402
import auth as authmod  # noqa: E402
import team as teammod  # noqa: E402
import dependency_monitor as depmon  # noqa: E402
from secret_mask import mask_secrets  # noqa: E402

# Reuse the scan engine prototype
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "scanner"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "ai"))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "reports"))
from sarif import SarifError, build_sarif, validate_sarif  # noqa: E402
from scan_badge import build_badge_svg  # noqa: E402
import certificates as certmod  # noqa: E402
import analytics as analyticsmod  # noqa: E402
import kpi as kpimod  # noqa: E402
import dashboard_auth as dashauthmod  # noqa: E402
import finding_detail as findingdetail  # noqa: E402
from builder import (  # noqa: E402
    ReportError, build_report, compliance_map, finding_fingerprint,
    lookup_compliance)
from pdf import render_pdf  # noqa: E402
from executive import build_executive_report  # noqa: E402
from executive_pdf import render_executive_pdf  # noqa: E402
from sink_audit import (  # noqa: E402
    audit_candidates,
    discover_sinks,
    enabled as sink_audit_enabled,
)
from groq_provider import make_llm_client, sanitize_text  # noqa: E402
from taintflow import extract_taint_path  # noqa: E402
from fix_suggestions import (  # noqa: E402
    extract_fix_context,
    generate_fix,
    validate_fix,
)
from patch_verify import verify_patch  # noqa: E402

# Durable queue (Celery + Redis); falls back to inline BackgroundTasks
# when BRAIMSEC_BROKER_URL is unset.
from tasks import (celery_app, enqueue_ai_review, enqueue_scan,
                   queue_enabled, SCAN_SOFT_LIMIT_S)  # noqa: E402


log = logging.getLogger(__name__)


def now():
    return datetime.now(timezone.utc).isoformat()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan: run the startup sequence before serving.

    Replaces the deprecated @app.on_event("startup") hook. The work
    itself stays in startup() (defined below) so tests can invoke it
    directly; this handler runs at server start, by which time the
    module is fully loaded. No shutdown teardown existed under
    on_event and none is needed now.
    """
    startup()
    yield


app = FastAPI(title="BraimSec API", version="0.1.0",
                lifespan=lifespan,
                # Built-in docs are disabled: the curated, fail-closed API
                # reference lives at GET /docs (+ /api/openapi.json),
                # generated from api/openapi.py.
                docs_url=None, redoc_url=None, openapi_url=None)


# ---------------------------------------------------------------------------
# Security hardening (prototype-grade — not a substitute for production auth)
# ---------------------------------------------------------------------------
MAX_ZIP_BYTES = 50 * 1024 * 1024  # 50 MB upload cap (compressed size)
# Decompression-bomb guards: the 50MB cap above measures compressed bytes only.
MAX_ZIP_UNCOMPRESSED_BYTES = 500 * 1024 * 1024  # 500 MB total extracted
MAX_ZIP_MEMBERS = 10_000
MAX_ZIP_MEMBER_BYTES = 100 * 1024 * 1024  # 100 MB per member
MAX_ZIP_COMPRESSION_RATIO = 100  # file_size / compress_size


def upload_limits_payload() -> dict:
    """Declared ZIP upload contract shown in UI/docs and enforced below."""
    return {
        "accepted_types": [".zip"],
        "max_compressed_bytes": MAX_ZIP_BYTES,
        "max_compressed_mb": MAX_ZIP_BYTES // (1024 * 1024),
        "max_uncompressed_bytes": MAX_ZIP_UNCOMPRESSED_BYTES,
        "max_uncompressed_mb": MAX_ZIP_UNCOMPRESSED_BYTES // (1024 * 1024),
        "max_entries": MAX_ZIP_MEMBERS,
        "max_member_bytes": MAX_ZIP_MEMBER_BYTES,
        "max_member_mb": MAX_ZIP_MEMBER_BYTES // (1024 * 1024),
        "max_compression_ratio": MAX_ZIP_COMPRESSION_RATIO,
        "isolation": ("Uploaded code is extracted into a per-scan directory "
                      "and scanned by the isolated runner; sources are "
                      "deleted after the scan completes."),
    }


def ai_status_payload() -> dict:
    """Honest AI-provider status; never exposes keys or endpoint secrets."""
    client = make_llm_client()
    configured = bool(getattr(client, "configured", False))
    provider = "none"
    if configured:
        if client.__class__.__name__ == "GroqClient":
            provider = "groq"
        else:
            api_url = str(getattr(client, "api_url", "")).lower()
            if "api.cloudflare.com/" in api_url and "/ai/v1" in api_url:
                provider = "cloudflare-workers-ai"
            elif "openrouter.ai/" in api_url:
                provider = "openrouter"
            elif "generativelanguage.googleapis.com/" in api_url:
                provider = "google-gemini"
            else:
                provider = "openai-compatible"
    return {
        "configured": configured,
        "provider": provider,
        "fix_suggestions": configured,
        "generic_guidance": True,
        "rescan_available": True,
        "note": ("AI fix generation is configured." if configured else
                 "AI fix generation is not configured on this server; "
                 "labelled generic guidance and rescan remain available."),
    }
# Sandbox for target_path: server-local scans may only read inside this root.
# Prevents LFI (e.g. target_path=/etc). Override with BRAIMSEC_SCAN_ROOT.
SCAN_ROOT = os.path.realpath(os.environ.get("BRAIMSEC_SCAN_ROOT", "/tmp/braimsec_scans"))
os.makedirs(SCAN_ROOT, exist_ok=True)


def shared_uploads_root() -> str | None:
    """HOST_DATA_DIR/uploads, or None outside the compose deployment.

    This is the ONLY tree the scan-runner service will mount into the
    sandbox (runner.validate_target rejects anything else with
    "target_dir outside uploads dir"), and the only tree shared at the
    same path by the api/worker/runner containers. Every scan target
    the server itself materializes (zip uploads, trial clones, VCS
    push clones, VCS rescans) must therefore live under it whenever
    HOST_DATA_DIR is set. VCS clones used to land under SCAN_ROOT
    ($HOST_DATA_DIR/scans in compose) and every push-triggered scan
    failed at the runner with HTTP 400 (found live 2026-12-21).
    """
    shared = os.environ.get("HOST_DATA_DIR")
    if not shared:
        return None
    root = os.path.join(shared, "uploads")
    os.makedirs(root, exist_ok=True)
    return root


def scan_clone_root() -> str:
    """Root for server-cloned scan targets (VCS push / rescan).

    Under uploads/ in production so the runner accepts the target;
    SCAN_ROOT in dev (no shared dir, scans run locally).
    """
    return shared_uploads_root() or SCAN_ROOT


API_KEY_ENV = "BRAIMSEC_API_KEY"

API_KEY = os.environ.get(API_KEY_ENV)
if not API_KEY:
    # Secure by default: an unset key means a random ephemeral one.
    # Printed to the operator's console only — never written to files.
    API_KEY = secrets.token_urlsafe(32)
    print(f"[braimsec] {API_KEY_ENV} not set — generated ephemeral API key (console only).")


@app.middleware("http")
async def api_key_gate(request: Request, call_next):
    """Require X-API-Key on every /api/* route. Dashboard static files stay open.

    Three credential types:
    - the master key (BRAIMSEC_API_KEY env): maps to the built-in 'owner' org.
    - per-customer keys (api_keys table, hashed): map to their org + plan.
    - user sessions (bss_ prefix, api/auth.py): email+password login for
      humans; accepted everywhere an API key works, carrying org + role.
    Sets request.state.org_id / request.state.plan for downstream handlers,
    plus request.state.actor (API key prefix, or 'owner' for the master key)
    for the audit trail. request.state.user_id is set for session callers
    only. The full key secret never leaves this middleware.
    /api/plans is public (pricing catalog for the marketing page).
    /api/checkout/crypto is public (new-customer crypto checkout; rate-limited).
    /api/checkout/paddle is public (new-customer card checkout session;
    rate-limited).
    /api/checkout/dodo is public (new-customer card checkout session via
    Dodo Payments; rate-limited).
    /api/webhooks/nowpayments is public (NOWPayments IPN; secured by HMAC).
    /api/webhooks/paddle is public (Paddle webhooks; secured by HMAC).
    /api/webhooks/dodo is public (Dodo webhooks; Standard Webhooks HMAC).
    /api/webhooks/github and /api/webhooks/gitlab are public (push receivers;
    secured by HMAC-SHA256 / token respectively).
    /api/trial/* is public (anonymous trial scans; layered rate limits and
    daily caps are the abuse control — see the trial section below).
    """
    public_paths = ("/api/plans", "/api/checkout/crypto",
                    "/api/checkout/paddle", "/api/checkout/dodo",
                    "/api/checkout/status", "/api/webhooks/nowpayments",
                    "/api/webhooks/paddle", "/api/webhooks/dodo",
                    "/api/webhooks/whop",
                    "/api/webhooks/github", "/api/webhooks/gitlab",
                    "/api/auth/register", "/api/auth/login",
                    "/api/auth/forgot", "/api/auth/reset",
                    "/api/team/invites/accept",
                    "/api/openapi.json",
                    "/api/health")
    path = request.url.path
    # The scan badge is public by design (README embedding): it exposes only
    # aggregate severity counts, never scan metadata (see scan_badge.py).
    is_badge = (path.startswith("/api/scans/") and path.endswith("/badge.svg"))
    # Certificate verification is public by design (QR codes on issued
    # certificates): exact cert number only, aggregate counts only —
    # see certificates.public_view. Issuance/revocation stay authed.
    is_cert_verify = (
        (path.startswith("/api/verify/") or path.startswith("/verify/")
         or path.startswith("/certificate/"))
        and request.method == "GET")
    # Public status pages are public by design (shareable service status):
    # /api/status/<slug> and /status/<slug> expose only enabled pages and
    # their org's targets / public incidents — no auth material, no keys.
    is_status = (path.startswith("/api/status/") or
                 path.startswith("/status/"))
    # The trial namespace is public by design (no-signup scans + lead
    # capture) — except GET /api/trial/leads, the owner-only sales list.
    is_trial = (path.startswith("/api/trial/")
                and not (request.method == "GET" and path in (
                    "/api/trial/leads", "/api/trial/leads.csv",
                    "/api/trial/stats", "/api/trial/email-preview")))
    # First-party analytics beacon from braimsec.world (api/analytics.py):
    # POST only, strict field allow-list, rate-limited, no input contents.
    # The summary stays behind the master key.
    is_track = (path == "/api/track" and request.method == "POST")
    # Dashboard password login/setup are public at the gate; the
    # handlers enforce the one-time token / password + rate limits.
    is_analytics_auth = (request.method == "POST" and path in
                         ("/api/analytics/login", "/api/analytics/setup"))
    # Main-dashboard password login/setup/logout likewise (separate
    # password, api/dashboard_auth.py). Logout only revokes the
    # caller's own session token.
    is_dashboard_auth = (request.method == "POST" and path in
                         ("/api/dashboard/login", "/api/dashboard/setup",
                          "/api/dashboard/logout"))
    # OAuth provider redirect: public at the gate; the one-time state
    # (hashed, 10-min TTL) binds it to the org that started the link.
    is_oauth_callback = (request.method == "GET"
                         and path.startswith("/api/vcs/oauth/")
                         and path.endswith("/callback"))
    # A valid main-dashboard session is READ-ONLY for the owner org:
    # GET on the explicit allow-list in dashboard_auth.read_allowed
    # (security overview + dashboard reads). Every write still needs
    # a real API key below — a session alone gets 401 there.
    if (dashauthmod.read_allowed(request.method, path)
            and dashauthmod.verify_session(
                request.headers.get("x-dashboard-session", ""))):
        request.state.org_id = OWNER_ORG_ID
        request.state.plan = "team"
        request.state.actor = "dashboard"
        request.state.role = "viewer"
        request.state.key_id = None
        request.state.user_id = None
        request.state.user_email = None
        request.state.project_id = None
        return await call_next(request)
    # A valid dashboard session may read the summary without any API key.
    if (((path == "/api/analytics/summary" and request.method == "GET")
            or (path == "/api/analytics/kpi" and request.method == "GET")
            or (path == "/api/analytics/kpi/goals"
                and request.method == "POST"))
            and analyticsmod.verify_session(
                request.headers.get("x-analytics-session", ""))):
        request.state.org_id = OWNER_ORG_ID
        request.state.plan = "team"
        request.state.actor = "owner"
        request.state.role = "owner"
        request.state.key_id = None
        request.state.user_id = None
        request.state.user_email = None
        request.state.project_id = None
        return await call_next(request)
    if (path.startswith("/api/") and path not in public_paths
            and not is_badge and not is_status and not is_trial
            and not is_cert_verify and not is_track
            and not is_analytics_auth and not is_dashboard_auth
            and not is_oauth_callback):
        presented = request.headers.get("x-api-key", "")
        org = None
        actor = ""
        role = "viewer"
        if presented:
            if secrets.compare_digest(presented, API_KEY):
                org = {"org_id": OWNER_ORG_ID, "plan": "team"}
                actor = "owner"
                role = "owner"
            elif presented.startswith(authmod.SESSION_PREFIX):
                org = authmod.verify_session(presented)
                actor = (org or {}).get("key_prefix", "")
                role = (org or {}).get("role", "viewer")
            else:
                org = verify_key(presented)
                actor = (org or {}).get("key_prefix", "")
                role = (org or {}).get("role", "viewer")
        if not org:
            return JSONResponse(
                {"detail": "Invalid or missing X-API-Key header"}, status_code=401
            )
        request.state.org_id = org["org_id"]
        request.state.plan = org["plan"]
        request.state.actor = actor
        request.state.role = role
        request.state.key_id = (org or {}).get("key_id")  # None for master key
        request.state.user_id = (org or {}).get("user_id")  # sessions only
        request.state.user_email = (org or {}).get("email")  # sessions only
        # Project scope: None = org-wide key; otherwise the key only sees
        # its own project's data.
        request.state.project_id = (org or {}).get("project_id")
    return await call_next(request)


# ---------------------------------------------------------------------------
# Rate limiting (slowapi). Added after api_key_gate so it runs FIRST:
# abuse is throttled before authentication is even checked.
# ---------------------------------------------------------------------------
def _rate_limit_key(request: Request) -> str:
    """Rate-limit identity: API key when present, client IP otherwise.

    Only a key prefix is used — the full secret never enters logs or storage.
    """
    presented = request.headers.get("x-api-key", "")
    if presented:
        return f"apikey:{presented[:8]}"
    return f"ip:{get_remote_address(request)}"


limiter = Limiter(key_func=_rate_limit_key, default_limits=["600/minute"])
app.state.limiter = limiter


@app.exception_handler(RateLimitExceeded)
async def rate_limit_handler(request: Request, exc: RateLimitExceeded):
    # slowapi's default handler omits Retry-After; clients need it to back off.
    # All windows here are per-minute, so 60s is the honest conservative value.
    return JSONResponse(
        {"detail": f"Rate limit exceeded: {exc.detail}"},
        status_code=429,
        headers={"Retry-After": "60"},
    )


app.add_middleware(SlowAPIMiddleware)
# Public status page on braimsec.world reads /api/health from the browser,
# and the first-party analytics beacon POSTs to /api/track from the same
# origin. GET+POST, no credentials, our own origin only — every other
# POST still needs an API key at the gate below.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["https://braimsec.world"],
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
    allow_credentials=False,
)

# Dashboard is a single inline-script/style page, so script/style need
# 'unsafe-inline'; everything else is locked to self. frame-ancestors
# 'none' + X-Frame-Options DENY stop clickjacking of the dashboard
# (the public badge is an <img>, unaffected by framing rules).
_CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; "
        "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
        "font-src 'self' data:; connect-src 'self'; "
        "frame-ancestors 'none'; base-uri 'self'; form-action 'self'; "
        "object-src 'none'")
# Public, cacheable-by-design API reads (no per-org data).
_PUBLIC_CACHEABLE = ("/api/plans", "/api/health", "/api/openapi.json")


def _security_headers(request: Request) -> dict:
    headers = {
        "Content-Security-Policy": _CSP,
        "X-Frame-Options": "DENY",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": ("camera=(), microphone=(), "
                               "geolocation=()"),
        "Cross-Origin-Opener-Policy": "same-origin",
    }
    # HSTS only on real HTTPS (Caddy terminates TLS and forwards the
    # proto): sending it on the plain-HTTP smoke stage would pin
    # browsers to https for an IP that has no certificate yet.
    proto = (request.headers.get("x-forwarded-proto")
             or request.url.scheme or "").split(",")[0].strip().lower()
    if proto == "https":
        headers["Strict-Transport-Security"] = (
            "max-age=31536000; includeSubDomains")
    path = request.url.path
    if (path.startswith("/api/") and path not in _PUBLIC_CACHEABLE
            and not path.endswith("/badge.svg")
            and not path.startswith("/api/status/")
            and not path.startswith("/api/verify/")):
        # Authenticated API data must not sit in shared/browser caches.
        # (report.pdf's ETag revalidation still works: no-store only
        # forbids storage, the handler's 304 path is unaffected.)
        headers["Cache-Control"] = "no-store"
    return headers


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    for name, value in _security_headers(request).items():
        response.headers.setdefault(name, value)
    return response


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    # Log (=> throttled owner alert via error_alerts) and answer with a
    # generic JSON 500: internals never leak to the caller. Headers are
    # set explicitly because ServerErrorMiddleware bypasses the user
    # middleware stack above.
    log.exception("unhandled error on %s %s",
                  request.method, request.url.path)
    return JSONResponse({"detail": "Internal server error"},
                        status_code=500,
                        headers=_security_headers(request))


def _safe_extract(z: zipfile.ZipFile, dest: str):
    """Extract a zip archive with Zip Slip + decompression-bomb guards."""
    dest_real = os.path.realpath(dest)
    members = z.infolist()
    if len(members) > MAX_ZIP_MEMBERS:
        raise HTTPException(400, f"ZIP has too many entries ({len(members)})")
    total = 0
    for member in members:
        # Symlinks can escape the sandbox on extraction: refuse them.
        if (member.external_attr >> 16) & 0o170000 == 0o120000:
            raise HTTPException(400, f"Symlinks not allowed in ZIP: {member.filename}")
        if member.file_size > MAX_ZIP_MEMBER_BYTES:
            raise HTTPException(400, f"ZIP member too large: {member.filename}")
        if member.file_size > 0 and member.compress_size > 0:
            if member.file_size / member.compress_size > MAX_ZIP_COMPRESSION_RATIO:
                raise HTTPException(400, f"Suspicious compression ratio: {member.filename}")
        total += member.file_size
        if total > MAX_ZIP_UNCOMPRESSED_BYTES:
            raise HTTPException(400, "ZIP uncompressed size exceeds limit")
        target = os.path.realpath(os.path.join(dest, member.filename))
        if target != dest_real and not target.startswith(dest_real + os.sep):
            raise HTTPException(400, f"Unsafe path in zip archive: {member.filename}")
    z.extractall(dest)


def _resolve_scan_target(target_path: str) -> str:
    """Resolve target_path inside the scan sandbox (LFI fix).

    realpath resolves '..' and symlinks; anything escaping SCAN_ROOT
    is rejected with 403. Without this, target_path allowed reading
    arbitrary server-local paths (e.g. /etc/passwd).
    """
    real = os.path.realpath(target_path)
    if real != SCAN_ROOT and not real.startswith(SCAN_ROOT + os.sep):
        raise HTTPException(403, "target_path must be inside the scan sandbox")
    if not os.path.isdir(real):
        raise HTTPException(400, f"Not a directory: {target_path}")
    return real


# Orphaned-scan recovery. A scan left in 'running'/'queued' across an API
# restart means its worker died (crash, OOM-kill, deploy) and will never
# report back — without recovery the client polls forever on a scan that
# can never complete. On every API startup such scans are failed honestly
# instead.
#
# Grace periods (not timeouts — the worker's own soft time limit already
# bounds a healthy scan):
# - 'running': the worker's full time budget + margin. A live worker can
#   never exceed SCAN_SOFT_LIMIT_S in 'running' (the soft limit fails the
#   scan from inside the task), so anything older had its worker die.
# - 'queued': 24h. A healthy durable queue delivers in seconds; after a
#   day nobody is coming for the scan.
ORPHAN_RUNNING_GRACE_S = SCAN_SOFT_LIMIT_S + 900
ORPHAN_QUEUED_GRACE_S = 86400


def _recover_orphaned_scans() -> int:
    """Fail scans whose worker died mid-flight. Returns the count recovered.

    Audit-logged per scan (actor 'system', action 'scan.failed') and
    fail-closed like the rest of main.py: a recovery that silently drops
    its audit records would be worse than a loud boot failure.
    Quota stays consumed — consistent with genuinely-failed scans: the
    attempt, not the outcome, is what the quota meters.
    """
    cutoff_running = (datetime.now(timezone.utc)
                      - timedelta(seconds=ORPHAN_RUNNING_GRACE_S)).isoformat()
    cutoff_queued = (datetime.now(timezone.utc)
                     - timedelta(seconds=ORPHAN_QUEUED_GRACE_S)).isoformat()
    db = get_db()
    try:
        rows = db.execute(
            "SELECT id, org_id, status FROM scans WHERE"
            " (status='running' AND COALESCE(started_at, created_at) < ?)"
            " OR (status='queued' AND created_at < ?)",
            (cutoff_running, cutoff_queued),
        ).fetchall()
        for r in rows:
            error = (
                f"worker lost: scan was '{r['status']}' with no completion "
                f"signal (recovered on API startup after grace period); "
                f"no findings were stored"
            )
            db.execute(
                "UPDATE scans SET status='failed', finished_at=?, error=?"
                " WHERE id=?",
                (now(), error, r["id"]),
            )
            # Same connection/transaction: a second connection here would
            # hit "database is locked" while the UPDATE holds the write
            # lock, and splitting them would break atomicity.
            log_event(r["org_id"], "system", "scan.failed", "scan", r["id"],
                      {"reason": "orphan_recovery",
                       "previous_status": r["status"]}, "", db=db)
        db.commit()
        if rows:
            log.warning("orphan recovery: failed %d worker-lost scan(s)",
                        len(rows))
        return len(rows)
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()


def startup():
    """Startup sequence, run by the lifespan handler (see above).

    Kept as a plain function so tests can invoke it directly.
    """
    init_db()
    seed_plans()
    ensure_owner_org()
    ensure_subscription(OWNER_ORG_ID)
    teammod.init_team_tables()
    _db = get_db()
    try:
        depmon.ensure_tables(_db)
    finally:
        _db.close()
    _recover_orphaned_scans()
    # Log-based critical-error alerts to the owner channels (throttled;
    # api/error_alerts.py). Installed at startup, not import, so tests
    # that merely import main never alert.
    from error_alerts import install_error_alert_handler  # noqa: E402
    install_error_alert_handler()


PERMISSION_CONFIRMED_ERROR = (
    "permission_confirmed=true is required: confirm you own this "
    "repository/target or have permission to scan it. / "
    "يلزم تأكيد الصلاحية: أكّد أنك تملك هذا المستودع/الهدف أو لديك "
    "إذن بفحصه (permission_confirmed=true).")


def _require_permission_confirmed(value) -> None:
    """Manual/trial scan creation needs an explicit ownership/permission
    confirmation (checkbox in the UI, permission_confirmed=true in the
    API). Automatic flows are exempt by design and never call this:
    GitHub/GitLab webhook + PR/MR scans of owner-linked repos, scheduled
    scans of a previously confirmed target, and rescans of a scan that
    was already confirmed when created."""
    if value is True or (isinstance(value, str)
                         and value.strip().lower() in
                         ("true", "1", "yes", "on")):
        return
    raise HTTPException(400, PERMISSION_CONFIRMED_ERROR)


def _new_scan(org_id: str, target_name: str, target_dir: str,
              cleanup_dir, background_tasks: BackgroundTasks,
              webhook_url: str | None = None,
              webhook_secret: str | None = None,
              baseline_scan_id: str | None = None,
              project_id: str | None = None,
              scan_id: str | None = None,
              vcs_repo_id: str | None = None,
              commit_sha: str | None = None,
              consume_quota: bool = True):
    """Create a scan owned by org_id. Consumes one unit of monthly quota.

    Raises HTTPException(402) when the org's plan quota is exhausted,
    HTTPException(503) when the durable queue is configured but unreachable.

    ``consume_quota=False`` is for system flows with their own abuse caps
    (the public trial): the scan is still recorded, just not billed
    against the owning org's plan quota.
    """
    # The completion-webhook signing secret is shown once in the
    # response and stored Fernet-encrypted (enc:v1: prefix); the raw
    # value never reaches the DB. Fail closed before consuming quota
    # if encryption is unavailable — never fall back to plaintext.
    stored_webhook_secret = None
    if webhook_secret:
        from secret_crypto import encrypt_at_rest
        try:
            stored_webhook_secret = encrypt_at_rest(webhook_secret)
        except Exception as e:  # noqa: BLE001
            raise HTTPException(
                503, "Webhook secret encryption unavailable.") from e
    if consume_quota and not consume_scan(org_id):
        allowed, used, quota = quota_status(org_id)
        raise HTTPException(
            402,
            f"Monthly scan quota exceeded ({used}/{quota} used). "
            "Upgrade your plan to continue scanning.",
        )
    scan_id = scan_id or uuid.uuid4().hex[:12]
    db = get_db()
    db.execute(
        "INSERT INTO scans (id, org_id, target_name, status, created_at,"
        " webhook_url, webhook_secret, target_dir, project_id,"
        " vcs_repo_id, commit_sha)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
        (scan_id, org_id, target_name, "queued", now(),
         webhook_url, stored_webhook_secret, target_dir, project_id,
         vcs_repo_id, commit_sha))
    db.commit()
    db.close()
    try:
        enqueue_scan(scan_id, target_dir, cleanup_dir, background_tasks,
                     baseline_scan_id)
    except Exception as e:  # noqa: BLE001 - e.g. broker unreachable
        db = get_db()
        db.execute("UPDATE scans SET status='failed', finished_at=?, error=?"
                   " WHERE id=?", (now(), f"queue unavailable: {e}", scan_id))
        db.commit()
        db.close()
        raise HTTPException(503, "Scan queue unavailable, try again shortly.")
    result = {"scan_id": scan_id, "status": "queued"}
    if webhook_secret:
        result["webhook_secret"] = webhook_secret
    return result


def _check_baseline(request: Request, baseline_scan_id: str) -> None:
    """Validate a baseline_scan_id for incremental scans (fail fast, no quota)."""
    from database import get_db
    org_id = request.state.org_id
    pid = getattr(request.state, "project_id", None)
    db = get_db()
    row = db.execute("SELECT org_id, project_id, status FROM scans WHERE id=?",
                     (baseline_scan_id,)).fetchone()
    db.close()
    if row is None:
        raise HTTPException(404, "baseline scan not found")
    if row["org_id"] != org_id:
        raise HTTPException(403, "baseline scan belongs to another organization")
    if pid and row["project_id"] != pid:
        raise HTTPException(403, "baseline scan belongs to another project")
    if row["status"] != "done":
        raise HTTPException(400,
                            f"baseline scan is not complete (status={row['status']})")


@app.post("/api/scans")
@limiter.limit("60/minute")
async def create_scan(
    request: Request,
    background_tasks: BackgroundTasks,
    target_path: str | None = Form(None),
    file: UploadFile | None = File(None),
    webhook_url: str | None = Form(None),
    baseline_scan_id: str | None = Form(None),
    project_id: str | None = Form(None),
    permission_confirmed: str | None = Form(None),
):
    """Start a scan from a server-local path or an uploaded zip.

    Quota is checked before any expensive work, and consumed only when a
    scan is actually created (validation failures cost nothing).

    Optional ``webhook_url`` (http/https): the worker POSTs a signed JSON
    payload (``X-BraimSec-Signature: sha256=...``) when the scan reaches a
    terminal state. The signing secret is returned once in the response.

    Optional ``baseline_scan_id``: run an incremental (diff-based) rescan
    against that scan's fingerprint baseline. Requires ``target_path`` —
    zip uploads are always full scans.

    Optional ``project_id``: file the scan under a project. A
    project-scoped key is always filed under its own project.

    ``permission_confirmed=true`` is required: the caller confirms they
    own the target or have permission to scan it. Checked after the
    role gate (viewers still get 403) and before quota/webhook work,
    so a rejected request consumes nothing.
    """
    require_role(request, "member")  # scans consume quota: not for viewers
    _require_permission_confirmed(permission_confirmed)
    require_webhooks_feature(request, webhook_url)
    org_id = request.state.org_id
    # Resolve the scan's project: scoped keys are pinned to their own
    # project; org-wide keys may name one (must belong to the org).
    key_pid = getattr(request.state, "project_id", None)
    if key_pid:
        if project_id and project_id != key_pid:
            raise HTTPException(
                403, "This key is scoped to its own project and cannot"
                     " file scans elsewhere")
        project_id = key_pid
    elif project_id:
        db = get_db()
        try:
            ok = db.execute("SELECT 1 FROM projects WHERE id=? AND org_id=?",
                            (project_id, org_id)).fetchone()
        finally:
            db.close()
        if not ok:
            raise HTTPException(400, "Unknown project_id for this org")
    allowed, used, quota = quota_status(org_id)
    if not allowed:
        raise HTTPException(
            402,
            f"Monthly scan quota exceeded ({used}/{quota} used). "
            "Upgrade your plan to continue scanning.",
        )
    webhook_secret = None
    if webhook_url:
        from ssrf_guard import validate_webhook_url
        try:
            validate_webhook_url(webhook_url)
        except ValueError as e:
            raise HTTPException(400, str(e))
        webhook_secret = secrets.token_hex(16)
    if file is not None:
        if baseline_scan_id:
            raise HTTPException(
                400, "baseline_scan_id requires target_path: zip uploads"
                " are always full scans")
        # Enforce the size cap while streaming (Content-Length headers can lie).
        chunks, size = [], 0
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            if size > MAX_ZIP_BYTES:
                raise HTTPException(
                    413, f"ZIP exceeds {MAX_ZIP_BYTES // (1024 * 1024)} MB limit")
            chunks.append(chunk)
        # The extracted target must live where the worker can see it.
        # Production (docker compose): api and worker are separate
        # containers sharing only HOST_DATA_DIR at the same path, so a
        # workdir under the api container's private /tmp is invisible to
        # the worker and every upload scan fails with
        # "target not a directory". Dev (same host): system temp is fine.
        # (Found by the first real production smoke test, 2026-10-02.)
        upload_root = shared_uploads_root() or tempfile.gettempdir()
        workdir = tempfile.mkdtemp(prefix="braimsec-", dir=upload_root)
        try:
            # Sanitize the client-supplied filename: a value like
            # "../../evil" would otherwise escape workdir (path
            # traversal on the upload itself). basename() strips every
            # directory component; "." / ".." / empty fall back to a
            # safe default.
            filename = os.path.basename(
                (file.filename or "").strip()) or "upload.zip"
            if filename in (".", ".."):
                filename = "upload.zip"
            dest = os.path.join(workdir, filename)
            with open(dest, "wb") as f:
                f.write(b"".join(chunks))
            if zipfile.is_zipfile(dest):
                extract_dir = os.path.join(workdir, "src")
                os.makedirs(extract_dir, exist_ok=True)
                with zipfile.ZipFile(dest) as z:
                    _safe_extract(z, extract_dir)
                target_dir = extract_dir
            else:
                raise HTTPException(
                    400, "Uploaded file must be a zip archive")
            result = _new_scan(org_id, filename, target_dir, workdir,
                               background_tasks, webhook_url,
                               webhook_secret, project_id=project_id)
        except BaseException:
            # Zero-retention also for rejected/failed uploads: the
            # uploaded archive must not linger on disk when no scan
            # will run to clean it up.
            shutil.rmtree(workdir, ignore_errors=True)
            raise
        _audit(request, "scan.created", "scan", result["scan_id"],
               {"target": filename, "via": "upload", "project_id": project_id,
                "permission_confirmed": True})
        return result

    if target_path:
        target_dir = _resolve_scan_target(target_path)
        if baseline_scan_id:
            _check_baseline(request, baseline_scan_id)
        result = _new_scan(org_id, os.path.basename(target_dir.rstrip("/")) or target_dir,
                           target_dir, None, background_tasks,
                           webhook_url, webhook_secret, baseline_scan_id,
                           project_id=project_id)
        _audit(request, "scan.created", "scan", result["scan_id"],
               {"target": target_dir, "via": "target_path",
                "baseline": bool(baseline_scan_id), "project_id": project_id,
                "permission_confirmed": True})
        return result

    raise HTTPException(400, "Provide target_path or upload a zip file")


def _public_scan(row) -> dict:
    """Scan row safe to return: never the webhook signing secret
    (shown once at creation) or the internal server target path."""
    scan = dict(row)
    scan.pop("webhook_secret", None)
    scan.pop("target_dir", None)
    return scan


@app.get("/api/scans")
def list_scans(request: Request, response: Response,
               limit: int = 200, offset: int = 0):
    # Org-scoped: a customer only ever sees their own scans.
    # Paginated (newest first): default page 200, max 500; the full
    # count rides in X-Total-Count so clients can page honestly.
    if not (1 <= limit <= 500) or offset < 0:
        raise HTTPException(400, "limit: 1..500, offset: >= 0")
    db = get_db()
    pred, params = _scan_scope(request, "")
    total = db.execute(
        f"SELECT COUNT(*) c FROM scans WHERE {pred}",
        params).fetchone()["c"]
    rows = db.execute(
        f"SELECT * FROM scans WHERE {pred} ORDER BY created_at DESC"
        " LIMIT ? OFFSET ?",
        (*params, limit, offset)).fetchall()
    db.close()
    response.headers["X-Total-Count"] = str(total)
    return [_public_scan(r) for r in rows]


# ---------------------------------------------------------------------------


@app.get("/api/scans/{scan_id}")
def scan_status(request: Request, scan_id: str):
    db = get_db()
    pred, params = _scan_scope(request, "")
    row = db.execute(f"SELECT * FROM scans WHERE id=? AND {pred}",
                     (scan_id, *params)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Scan not found")
    scan = _public_scan(row)
    summary = db.execute(
        "SELECT severity, COUNT(*) c FROM findings WHERE scan_id=? GROUP BY severity",
        (scan_id,)).fetchall()
    db.close()
    scan["severity_summary"] = {r["severity"]: r["c"] for r in summary}
    return scan


@app.get("/api/scans/{scan_id}/results")
def scan_results(request: Request, scan_id: str, severity: str | None = None,
                 triage_status: str | None = None,
                 assigned_to: str | None = None):
    db = get_db()
    pred, params = _scan_scope(request, "")
    exists = db.execute(f"SELECT 1 FROM scans WHERE id=? AND {pred}",
                        (scan_id, *params)).fetchone()
    if not exists:
        db.close()
        raise HTTPException(404, "Scan not found")
    q = ("SELECT f.id, f.tool, f.rule_id, f.severity, f.message, f.file,"
         " f.line, f.col, f.end_line, f.snippet, f.snippet_start_line,"
         " f.risk, f.cvss_vector, f.cvss_score, f.fixed_version,"
         " f.ai_verdict, f.ai_confidence, f.ai_explanation,"
         " f.ai_fix, (f.fix_generated_at IS NOT NULL) AS has_fix, "
         "COALESCE(t.status,'open') AS triage_status,"
         " t.assigned_to AS triage_assignee, t.note AS triage_note "
         "FROM findings f LEFT JOIN finding_triage t"
         " ON t.finding_id=f.id WHERE f.scan_id=?")
    params = [scan_id]
    if severity:
        q += " AND f.severity=?"
        params.append(severity)
    if triage_status:
        if triage_status not in TRIAGE_STATUSES:
            db.close()
            raise HTTPException(400, f"triage_status: one of {TRIAGE_STATUSES}")
        q += " AND COALESCE(t.status,'open')=?"
        params.append(triage_status)
    if assigned_to:
        q += " AND t.assigned_to=?"
        params.append(assigned_to)
    rows = db.execute(q, params).fetchall()
    db.close()
    out = []
    for r in rows:
        d = dict(r)
        if isinstance(d.get("risk"), str):
            try:
                d["risk"] = json.loads(d["risk"])
            except ValueError:
                d["risk"] = None
        out.append(d)
    return out


CSV_COLUMNS = ("id", "tool", "rule_id", "severity", "file", "line", "col",
               "message", "triage_status", "triage_assignee",
               "ai_verdict", "ai_confidence")

# CSV formula-injection guard. RFC 4180 quoting protects CSV *structure*
# (commas/quotes/newlines) but not the *viewer*: a cell that starts with
# =, +, - or @ is evaluated as a formula when the export is opened in
# Excel/LibreOffice, and finding messages can carry attacker-influenced
# text from scanned code (e.g. "=cmd|'/c calc'!A0"). Prefixing such cells
# with a single quote keeps them inert text while staying human-readable.
_CSV_FORMULA_PREFIXES = ("=", "+", "-", "@")


def _csv_cell(value):
    """Neutralize spreadsheet formula injection in one CSV cell."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    if text.lstrip()[:1] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


@app.get("/api/scans/{scan_id}/results.csv")
@limiter.limit("30/minute")
def scan_results_csv(request: Request, scan_id: str,
                     severity: str | None = None):
    """CSV export of a scan's findings (auditor-friendly).

    Same filters/visibility as GET /api/scans/{id}/results (org-scoped,
    RBAC, 404 for a missing or foreign scan). RFC 4180 quoting via the
    csv module — messages with commas/quotes/newlines stay intact.
    Cells starting with = + - @ are prefixed with ' (formula-injection
    guard — finding messages may carry attacker-influenced text).
    Downloads as ``braimsec-<scan_id>-results.csv``.
    """
    findings = scan_results(request, scan_id, severity=severity)
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(CSV_COLUMNS)
    for f in findings:
        w.writerow([_csv_cell(f.get(c, "")) for c in CSV_COLUMNS])
    body = buf.getvalue().encode("utf-8")
    return Response(
        content=body, media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="braimsec-{scan_id}-results.csv"'})


@app.get("/api/trends")
@limiter.limit("60/minute")
def scan_trends(request: Request, days: int = 90,
                project_id: str | None = None):
    """Vulnerability trends over time for the caller's completed scans.

    One point per completed scan, chronological. ``new``/``fixed`` are
    computed against the immediately previous completed scan in the same
    scope, using the stable finding identity (tool|rule_id|file|message —
    line/column insensitive, same as the alerting path). ``days=0`` means
    all time. Viewers may read; project-scoped keys see only their own
    project.
    """
    from scheduler import finding_fingerprint  # noqa: E402
    if days < 0:
        raise HTTPException(400, "days: >= 0 (0 = all time)")
    key_pid = getattr(request.state, "project_id", None)
    if key_pid and project_id and project_id != key_pid:
        raise HTTPException(
            403, "Project-scoped keys cannot query other projects")
    db = get_db()
    eff_project = key_pid or project_id
    if eff_project and not key_pid:
        prow = db.execute(
            "SELECT id FROM projects WHERE id=? AND org_id=?",
            (eff_project, request.state.org_id)).fetchone()
        if not prow:
            db.close()
            raise HTTPException(404, "Project not found")
    pred, params = _scan_scope(request, "s")
    q = (f"SELECT s.id, s.target_name, s.project_id, s.created_at FROM scans s"
         f" WHERE {pred} AND s.status='done'")
    if eff_project and not key_pid:
        q += " AND s.project_id=?"
        params.append(eff_project)
    q += " ORDER BY s.created_at ASC"
    rows = db.execute(q, params).fetchall()
    if days > 0:
        cutoff = (datetime.now(timezone.utc) -
                  timedelta(days=days)).isoformat()
        rows = [r for r in rows if (r["created_at"] or "") >= cutoff]
    points = []
    prev_fps: set[str] = set()
    for r in rows:
        fr = db.execute(
            "SELECT tool, rule_id, severity, message, file FROM findings"
            " WHERE scan_id=?", (r["id"],)).fetchall()
        by_sev: dict[str, int] = {}
        fps: set[str] = set()
        for f in fr:
            sev = f["severity"] or "note"
            by_sev[sev] = by_sev.get(sev, 0) + 1
            fps.add(finding_fingerprint(f["tool"], f["rule_id"],
                                        f["file"], f["message"]))
        total = len(fr)
        for canon in ("error", "warning", "note"):
            by_sev.setdefault(canon, 0)
        points.append({
            "scan_id": r["id"],
            "target_name": r["target_name"],
            "project_id": r["project_id"],
            "created_at": r["created_at"],
            "total": total,
            "by_severity": by_sev,
            "new": len(fps - prev_fps),
            "fixed": len(prev_fps - fps),
        })
        prev_fps = fps
    db.close()
    if len(points) >= 2:
        delta = points[-1]["total"] - points[-2]["total"]
        trend = ("improving" if delta < 0
                 else "worsening" if delta > 0 else "stable")
    else:
        delta = 0
        trend = "insufficient"
    return {
        "points": points,
        "summary": {
            "scans": len(points),
            "period_days": days,
            "project_id": eff_project,
            "latest_total": points[-1]["total"] if points else 0,
            "previous_total": points[-2]["total"] if len(points) > 1 else None,
            "delta": delta,
            "trend": trend,
        },
    }


@app.get("/api/scans/{scan_id}/diff")
@limiter.limit("60/minute")
def scan_diff(request: Request, scan_id: str, against: str):
    """Diff two completed scans: new / fixed / persisting findings.

    Findings are matched by the stable fingerprint (tool|rule_id|file|message
    — line/column insensitive), the same identity used by alerting, trends
    and SARIF. ``scan_id`` is the newer scan, ``against`` the baseline.

    Both scans must be visible to the caller (404 otherwise) and completed
    (400 otherwise). They must target the same project/target — a mismatch
    is a 400, never a silent apples-to-oranges comparison. Viewers may read.
    """
    from scheduler import finding_fingerprint  # noqa: E402
    db = get_db()
    pred, params = _scan_scope(request, "")

    def _load(sid):
        row = db.execute(
            "SELECT id, target_name, project_id, status, created_at,"
            " total_findings FROM scans WHERE id=? AND " + pred,
            (sid, *params)).fetchone()
        return dict(row) if row else None

    if against == scan_id:
        db.close()
        raise HTTPException(400, "Cannot diff a scan against itself")
    newer = _load(scan_id)
    older = _load(against)
    if not newer or not older:
        db.close()
        raise HTTPException(404, "Scan not found")
    for s in (newer, older):
        if s["status"] != "done":
            db.close()
            raise HTTPException(
                400, f"Scan {s['id']} is not completed "
                     f"(status={s['status']})")
    if (newer["project_id"] or older["project_id"]) and \
            newer["project_id"] != older["project_id"]:
        db.close()
        raise HTTPException(400, "Scans belong to different projects")
    if newer["target_name"] != older["target_name"]:
        db.close()
        raise HTTPException(
            400, "Scans target different codebases "
                 f"({newer['target_name']!r} vs {older['target_name']!r})")

    def _rows(sid):
        return db.execute(
            "SELECT id, tool, rule_id, severity, message, file, line, col"
            " FROM findings WHERE scan_id=?", (sid,)).fetchall()

    new_rows = _rows(scan_id)
    old_rows = _rows(against)
    db.close()

    def _fp(f):
        return finding_fingerprint(f["tool"], f["rule_id"], f["file"],
                                   f["message"])

    def _dedup(rows):
        seen = {}
        for f in rows:  # first occurrence wins — deterministic
            seen.setdefault(_fp(f), dict(f))
        return seen

    new_map = _dedup(new_rows)
    old_map = _dedup(old_rows)
    new_only = [new_map[k] for k in new_map if k not in old_map]
    fixed_only = [old_map[k] for k in old_map if k not in new_map]
    persisting = [new_map[k] for k in new_map if k in old_map]

    def _by_sev(rows):
        d: dict[str, int] = {}
        for f in rows:
            sev = f.get("severity") or "note"
            d[sev] = d.get(sev, 0) + 1
        return d

    old_total = len(old_rows)
    fix_rate = round(len(fixed_only) / old_total, 3) if old_total else 0.0
    return {
        "scan": {"id": scan_id, "target_name": newer["target_name"],
                 "created_at": newer["created_at"], "total": len(new_rows)},
        "against": {"id": against, "target_name": older["target_name"],
                    "created_at": older["created_at"], "total": old_total},
        "summary": {
            "new": len(new_only),
            "fixed": len(fixed_only),
            "persisting": len(persisting),
            "fix_rate": fix_rate,
            "new_by_severity": _by_sev(new_only),
            "fixed_by_severity": _by_sev(fixed_only),
        },
        "new": new_only,
        "fixed": fixed_only,
        "persisting": persisting,
    }


@app.get("/api/security/overview")
@limiter.limit("60/minute")
def security_overview(request: Request, trend_limit: int = 12):
    """Integrated security dashboard data for the caller's scope.

    One payload for the dashboard's security tab: per project/target the
    latest completed scan with severity counters folded to
    critical/high/medium/low (same mapping as certificates/scan badge:
    error->critical, warning->high, note/info/low->low, medium stays),
    the change against the previous completed scan of the same
    project/target (new/fixed/persisting by the stable finding
    fingerprint tool|rule_id|file|message — line/column insensitive,
    the same identity as diff/trends/alerting), honest fix status
    derived from that comparison plus the real triage states recorded
    on the latest scan's findings, a chronological trend of the last
    ``trend_limit`` completed scans, and the most recent scans in any
    status. Org-scoped like every scan surface; project-scoped keys
    see only their project; the master key sees the owner org (the
    existing visibility model — never another customer's org).
    Viewers may read. No counters are invented: a project with no
    completed scan reports ``latest_scan: null`` and no changes.
    """
    from scheduler import finding_fingerprint  # noqa: E402
    if trend_limit < 1 or trend_limit > 50:
        raise HTTPException(400, "trend_limit: 1..50")
    db = get_db()
    pred, params = _scan_scope(request, "s")
    scans = [dict(r) for r in db.execute(
        "SELECT s.id, s.org_id, s.project_id, s.target_name, s.status,"
        " s.created_at, s.finished_at, s.total_findings"
        f" FROM scans s WHERE {pred}"
        " ORDER BY s.created_at DESC, s.id DESC", params).fetchall()]
    key_pid = getattr(request.state, "project_id", None)
    pq = "SELECT id, name FROM projects WHERE org_id=?"
    pparams = [request.state.org_id]
    if key_pid:
        pq += " AND id=?"
        pparams.append(key_pid)
    projects = [dict(r) for r in db.execute(
        pq + " ORDER BY name", pparams).fetchall()]
    proj_names = {p["id"]: p["name"] for p in projects}

    # Group scans by (project, target): a project scanned under two
    # target names is two rows, never a silent merge of codebases.
    groups: dict[tuple, dict] = {}
    for s in scans:  # newest first
        key = (s["project_id"] or "", s["target_name"] or "")
        g = groups.setdefault(key, {
            "project_id": s["project_id"],
            "project_name": proj_names.get(s["project_id"]),
            "target_name": s["target_name"],
            "scan_count": 0, "done_count": 0, "done": [],
            "latest_any": s,
        })
        g["scan_count"] += 1
        if s["status"] == "done":
            g["done_count"] += 1
            if len(g["done"]) < 2:
                g["done"].append(s)
    # Registered projects with no scans yet still appear (honest empty).
    seen_pids = {k[0] for k in groups if k[0]}
    for p in projects:
        if p["id"] not in seen_pids:
            groups[(p["id"], "")] = {
                "project_id": p["id"], "project_name": p["name"],
                "target_name": None, "scan_count": 0, "done_count": 0,
                "done": [], "latest_any": None,
            }

    done_scans = [s for s in scans if s["status"] == "done"]
    trend_scans = list(reversed(done_scans[:trend_limit]))
    recent_scans = scans[:20]
    # Findings only for the scans this payload actually describes.
    need_ids = {s["id"] for g in groups.values() for s in g["done"]}
    need_ids |= {s["id"] for s in trend_scans}
    need_ids |= {s["id"] for s in recent_scans if s["status"] == "done"}
    findings_by_scan: dict[str, list] = {sid: [] for sid in need_ids}
    triage_by_scan: dict[str, dict] = {}
    if need_ids:
        marks = ",".join("?" * len(need_ids))
        for r in db.execute(
                "SELECT f.scan_id, f.tool, f.rule_id, f.severity,"
                " f.message, f.file, f.line,"
                " COALESCE(t.status,'open') AS triage_status"
                " FROM findings f LEFT JOIN finding_triage t"
                " ON t.finding_id=f.id"
                f" WHERE f.scan_id IN ({marks})",
                sorted(need_ids)).fetchall():
            findings_by_scan[r["scan_id"]].append(dict(r))
    db.close()

    def _counts(rows):
        raw: dict[str, int] = {}
        for f in rows:
            sev = (f.get("severity") or "note").lower()
            raw[sev] = raw.get(sev, 0) + 1
        return certmod.fold_counts(raw)

    def _scan_view(s):
        if s is None:
            return None
        rows = findings_by_scan.get(s["id"], [])
        return {
            "id": s["id"], "status": s["status"],
            "target_name": s["target_name"],
            "project_id": s["project_id"],
            "created_at": s["created_at"],
            "finished_at": s["finished_at"],
            "total": len(rows) if s["status"] == "done"
                     else (s["total_findings"] or 0),
            "by_severity": _counts(rows) if s["status"] == "done"
                           else None,
        }

    def _fp_map(rows):
        seen = {}
        for f in rows:  # first occurrence wins — deterministic
            seen.setdefault(finding_fingerprint(
                f["tool"], f["rule_id"], f["file"], f["message"]), f)
        return seen

    out_projects = []
    totals = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    open_by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    agg = {"new": 0, "fixed": 0, "persisting": 0, "compared": 0}
    triage_totals = {st: 0 for st in TRIAGE_STATUSES}
    for g in groups.values():
        latest = g["done"][0] if g["done"] else None
        previous = g["done"][1] if len(g["done"]) > 1 else None
        changes = None
        fix_state = "insufficient"
        triage = None
        if latest is not None:
            rows = findings_by_scan.get(latest["id"], [])
            for sev, n in _counts(rows).items():
                totals[sev] += n
            triage = {st: 0 for st in TRIAGE_STATUSES}
            for f in rows:
                st = f.get("triage_status") or "open"
                if st in triage:
                    triage[st] += 1
                    triage_totals[st] += 1
                if st in ("open", "in_progress"):
                    open_by_severity[findingdetail.fold_severity(
                        f.get("severity"))] += 1
            if not rows:
                fix_state = "clean"
            if previous is not None:
                new_map = _fp_map(rows)
                old_map = _fp_map(findings_by_scan.get(previous["id"], []))
                new_only = [new_map[k] for k in new_map if k not in old_map]
                fixed_only = [old_map[k] for k in old_map
                              if k not in new_map]
                persisting = [new_map[k] for k in new_map if k in old_map]
                old_total = len(findings_by_scan.get(previous["id"], []))
                changes = {
                    "new": len(new_only), "fixed": len(fixed_only),
                    "persisting": len(persisting),
                    "fix_rate": round(len(fixed_only) / old_total, 3)
                                if old_total else 0.0,
                    "new_by_severity": _counts(new_only),
                    "fixed_by_severity": _counts(fixed_only),
                    "previous_scan_id": previous["id"],
                    "previous_created_at": previous["created_at"],
                }
                agg["new"] += len(new_only)
                agg["fixed"] += len(fixed_only)
                agg["persisting"] += len(persisting)
                agg["compared"] += 1
                if rows:
                    delta = len(rows) - old_total
                    fix_state = ("improving" if delta < 0 else
                                 "worsening" if delta > 0 else "stable")
        out_projects.append({
            "project_id": g["project_id"],
            "project_name": g["project_name"],
            "target_name": g["target_name"],
            "scan_count": g["scan_count"],
            "done_count": g["done_count"],
            "latest_scan": _scan_view(latest),
            "latest_any_scan": _scan_view(g["latest_any"]),
            "changes": changes,
            "fix_state": fix_state,
            "triage": triage,
        })
    # Busiest risk first: critical, then high, then total; empty last.
    def _risk(p):
        sev = (p["latest_scan"] or {}).get("by_severity") or {}
        return (-sev.get("critical", 0), -sev.get("high", 0),
                -sum(sev.values()),
                (p["project_name"] or p["target_name"] or ""))
    out_projects.sort(key=_risk)

    total_findings = sum(totals.values())
    return {
        "generated_at": now(),
        "summary": {
            "projects": len(out_projects),
            "targets": sum(1 for g in groups.values()
                           if g["target_name"]),
            "scans_total": len(scans),
            "scans_done": len(done_scans),
            "scans_running": sum(1 for s in scans
                                 if s["status"] == "running"),
            "scans_waiting": sum(1 for s in scans
                                 if s["status"] == "queued"),
            "scans_failed": sum(1 for s in scans
                                if s["status"] == "failed"),
            "latest_scan_at": scans[0]["created_at"] if scans else None,
            "open_findings": total_findings,
            "by_severity": totals,
            "severity_percent": {
                sev: (round(100.0 * n / total_findings, 2)
                      if total_findings else 0.0)
                for sev, n in totals.items()},
            "open_by_severity": open_by_severity,
            "changes": {
                "new": agg["new"], "fixed": agg["fixed"],
                "persisting": agg["persisting"],
                "compared_projects": agg["compared"],
            },
            "triage": triage_totals,
        },
        "projects": out_projects,
        "trend": [_scan_view(s) for s in trend_scans],
        "recent_scans": [_scan_view(s) for s in recent_scans],
    }


@app.get("/api/security/findings")
@limiter.limit("60/minute")
def security_findings(request: Request, scan_id: str | None = None,
                      severity: str | None = None,
                      triage_status: str | None = None):
    """Enriched findings for the rich security report.

    Without ``scan_id``: the findings of the latest completed scan of
    every (project, target) group in the caller's scope — exactly the
    grouping GET /api/security/overview counts, so the summary here
    reconciles with the overview totals. With ``scan_id``: that scan
    only (404 when not visible to the caller), whatever its status.

    ``severity`` filters on the folded severity
    (critical|high|medium|low); ``triage_status`` on the real triage
    state. The summary always describes the full selected set (before
    filters) so dashboard counters stay stable while filtering;
    ``summary.filtered_total`` is the size of the returned list.
    "Open" means triage open or in_progress. Each finding is enriched
    by finding_detail.enrich_finding (cause / safe-verification
    reproduction / fix, each labeled with its source). Viewers may
    read; project-scoped keys see only their project.
    """
    if severity is not None and severity not in \
            findingdetail.SEVERITIES_FOLDED:
        raise HTTPException(
            400, "severity: one of "
                 f"{findingdetail.SEVERITIES_FOLDED}")
    if triage_status is not None and triage_status not in TRIAGE_STATUSES:
        raise HTTPException(400, f"triage_status: one of {TRIAGE_STATUSES}")
    db = get_db()
    pred, params = _scan_scope(request, "s")
    if scan_id:
        row = db.execute(
            f"SELECT s.id FROM scans s WHERE s.id=? AND {pred}",
            (scan_id, *params)).fetchone()
        if row is None:
            db.close()
            raise HTTPException(404, "Scan not found")
        scan_ids = [scan_id]
    else:
        scans = db.execute(
            "SELECT s.id, s.project_id, s.target_name, s.status"
            f" FROM scans s WHERE {pred}"
            " ORDER BY s.created_at DESC, s.id DESC", params).fetchall()
        scan_ids = []
        seen_groups = set()
        for s in scans:  # newest first: first done per group wins
            key = (s["project_id"] or "", s["target_name"] or "")
            if s["status"] == "done" and key not in seen_groups:
                seen_groups.add(key)
                scan_ids.append(s["id"])
    rows = []
    if scan_ids:
        marks = ",".join("?" * len(scan_ids))
        rows = [dict(r) for r in db.execute(
            "SELECT f.id, f.scan_id, f.tool, f.rule_id, f.severity,"
            " f.message, f.file, f.line, f.col, f.end_line, f.snippet,"
            " f.snippet_start_line, f.risk, f.cvss_vector, f.cvss_score,"
            " f.fixed_version, f.ai_verdict,"
            " f.ai_confidence, f.ai_explanation, f.ai_fix, f.fix_diff,"
            " f.fix_explanation, f.fix_confidence, f.fix_caveats,"
            " f.fix_checks, f.fix_generated_at,"
            " COALESCE(t.status,'open') AS triage_status,"
            " t.assigned_to AS triage_assignee,"
            " t.note AS triage_note,"
            " s.target_name, s.project_id"
            " FROM findings f JOIN scans s ON s.id=f.scan_id"
            " LEFT JOIN finding_triage t ON t.finding_id=f.id"
            f" WHERE f.scan_id IN ({marks})",
            scan_ids).fetchall()]
    # Post-fix verification per finding: compare each selected scan with
    # the previous done scan of the same (project, target) finished
    # before it. No baseline -> not_verified (never claimed fixed).
    ver_status = {}
    ver_counts = {"new": 0, "persisting": 0, "fixed": 0,
                  "not_verified": 0}
    for sid in scan_ids:
        srow = db.execute(
            "SELECT project_id, target_name, finished_at FROM scans"
            " WHERE id=?", (sid,)).fetchone()
        base = None
        if srow is not None and srow["finished_at"]:
            base = db.execute(
                "SELECT id FROM scans WHERE org_id=? AND target_name=?"
                " AND status='done' AND id!=? AND project_id IS ?"
                " AND finished_at < ?"
                " ORDER BY finished_at DESC LIMIT 1",
                (request.state.org_id, srow["target_name"], sid,
                 srow["project_id"], srow["finished_at"])).fetchone()
        cur_rows = [r for r in rows if r["scan_id"] == sid]
        if base is None:
            for r in cur_rows:
                ver_status[r["id"]] = "not_verified"
            ver_counts["not_verified"] += len(cur_rows)
            continue
        prev_fps = {finding_fingerprint(dict(r)) for r in db.execute(
            "SELECT tool, rule_id, file, message FROM findings"
            " WHERE scan_id=?", (base["id"],)).fetchall()}
        cur_fps = set()
        for r in cur_rows:
            fp = finding_fingerprint(r)
            cur_fps.add(fp)
            st = "persisting" if fp in prev_fps else "new"
            ver_status[r["id"]] = st
            ver_counts[st] += 1
        ver_counts["fixed"] += len(prev_fps - cur_fps)
    db.close()

    by_severity = {sev: 0 for sev in findingdetail.SEVERITIES_FOLDED}
    open_by_severity = {sev: 0 for sev in findingdetail.SEVERITIES_FOLDED}
    by_triage = {st: 0 for st in TRIAGE_STATUSES}
    enriched = []
    for r in rows:
        f = findingdetail.enrich_finding(r)
        f["verification_status"] = ver_status.get(r["id"],
                                                  "not_verified")
        comp = lookup_compliance(r.get("rule_id"), r.get("tool"))
        f["reference_mapping"] = comp or {"unmapped": True}
        by_severity[f["severity_folded"]] += 1
        st = f.get("triage_status") or "open"
        if st in by_triage:
            by_triage[st] += 1
        if st in ("open", "in_progress"):
            open_by_severity[f["severity_folded"]] += 1
        enriched.append(f)

    filtered = [f for f in enriched
                if (severity is None
                    or f["severity_folded"] == severity)
                and (triage_status is None
                     or (f.get("triage_status") or "open")
                     == triage_status)]
    rank = {sev: i for i, sev in
            enumerate(findingdetail.SEVERITIES_FOLDED)}
    filtered.sort(key=lambda f: (
        rank[f["severity_folded"]],
        f.get("file") or "",
        f.get("line") if f.get("line") is not None else 1 << 30,
        f.get("id") or 0))
    return {
        "generated_at": now(),
        "scan_ids": scan_ids,
        "summary": {
            "total": len(enriched),
            "filtered_total": len(filtered),
            "by_severity": by_severity,
            "by_triage": by_triage,
            "open_by_severity": open_by_severity,
            "verification": ver_counts,
        },
        "findings": filtered,
    }


def _rescan_vcs_clone(scan_id: str, repo_url: str, branch: str,
                      dest: str, workdir: str,
                      baseline_scan_id: str | None):
    """Background half of a VCS rescan: clone branch head, then scan.

    Runs after the response (BackgroundTasks) or inline in tests. The
    placeholder scan row already exists as queued; any failure marks
    it failed with the error instead of leaving it queued forever.
    ``clone_repo(url, branch, branch, dest)`` clones the branch and
    checks out its head (verified: fetch/checkout of the branch name
    resolves to the branch tip and returns the real HEAD sha), unlike
    clone_public_repo which only ever clones the default branch.
    """
    from vcs import clone_repo  # noqa: E402
    try:
        sha = clone_repo(repo_url, branch, branch, dest)
        db = get_db()
        try:
            row = db.execute("SELECT status FROM scans WHERE id=?",
                             (scan_id,)).fetchone()
            if row is None or row["status"] != "queued":
                # Cancelled/deleted while cloning: do not resurrect.
                shutil.rmtree(workdir, ignore_errors=True)
                return
            db.execute(
                "UPDATE scans SET target_dir=?, commit_sha=? WHERE id=?",
                (dest, sha, scan_id))
            db.commit()
        finally:
            db.close()
        # cleanup_dir=workdir: sources are deleted after the scan
        # (zero-retention); the next rescan clones again.
        enqueue_scan(scan_id, dest, workdir, None, baseline_scan_id)
    except Exception as e:  # noqa: BLE001 - recorded on the scan row
        shutil.rmtree(workdir, ignore_errors=True)
        db = get_db()
        try:
            db.execute(
                "UPDATE scans SET status='failed', finished_at=?,"
                " error=? WHERE id=? AND status='queued'",
                (now(), f"rescan clone failed: {e}"[:500], scan_id))
            db.commit()
        finally:
            db.close()


@app.post("/api/scans/{scan_id}/rescan")
@limiter.limit("60/minute")
def rescan_scan(request: Request, scan_id: str,
                background_tasks: BackgroundTasks):
    """Re-scan the same target as an existing scan.

    Member role required. The source scan must be visible in the
    caller's scope (404 otherwise). A queued/running scan for the
    same org+project+target already in flight is a 409 naming the
    existing scan (the source itself does not count). Resolution
    order: (a) the source target_dir still exists on disk — scan it
    again under the same target_name/project, baseline = source when
    it completed; (b) the source came from a still-enabled VCS repo
    of the same org — queue a placeholder scan (quota consumed) and
    clone the branch head in the background, keeping the source
    target_name so diff grouping stays one group; (c) otherwise an
    No permission_confirmed needed here: a rescan repeats a target
    whose ownership/permission was confirmed at creation (or an
    owner-linked VCS repo). The honest 409: sources were deleted
    (zero-retention) and the code must be re-uploaded or the repo
    reconnected. Consumes one scan of quota like a normal scan.
    """
    require_role(request, "member")
    org_id = request.state.org_id
    db = get_db()
    pred, params = _scan_scope(request, "s")
    src = db.execute(
        f"SELECT s.* FROM scans s WHERE s.id=? AND {pred}",
        (scan_id, *params)).fetchone()
    if src is None:
        db.close()
        raise HTTPException(404, "Scan not found")
    src = dict(src)
    existing = db.execute(
        "SELECT id FROM scans WHERE org_id=? AND project_id IS ?"
        " AND target_name=? AND status IN ('queued','running')"
        " AND id<>? ORDER BY created_at DESC, id DESC LIMIT 1",
        (org_id, src["project_id"], src["target_name"],
         scan_id)).fetchone()
    repo = None
    if src.get("vcs_repo_id"):
        repo = db.execute(
            "SELECT * FROM vcs_repos WHERE id=? AND org_id=?",
            (src["vcs_repo_id"], org_id)).fetchone()
        repo = dict(repo) if repo else None
    db.close()
    if existing is not None:
        return JSONResponse(
            {"detail": "A scan for this target is already queued or "
                       "running; wait for it to finish before "
                       "rescanning.",
             "code": "rescan_in_progress",
             "existing_scan_id": existing["id"]},
            status_code=409)
    baseline = scan_id if src["status"] == "done" else None

    target_dir = src.get("target_dir")
    if target_dir and os.path.isdir(target_dir):
        result = _new_scan(
            org_id, src["target_name"], target_dir, None,
            background_tasks, baseline_scan_id=baseline,
            project_id=src["project_id"],
            vcs_repo_id=src.get("vcs_repo_id"))
        _audit(request, "scan.rescan", "scan", result["scan_id"],
               {"rescan_of": scan_id, "via": "target_dir"})
        return {"scan_id": result["scan_id"], "status": "queued",
                "rescan_of": scan_id}

    if repo is not None and repo.get("enabled"):
        if not consume_scan(org_id):
            allowed, used, quota = quota_status(org_id)
            raise HTTPException(
                402,
                f"Monthly scan quota exceeded ({used}/{quota} used). "
                "Upgrade your plan to continue scanning.")
        new_id = uuid.uuid4().hex[:12]
        workdir = os.path.join(scan_clone_root(), "vcs-rescan", new_id)
        dest = os.path.join(workdir, "src")
        db = get_db()
        try:
            db.execute(
                "INSERT INTO scans (id, org_id, target_name, status,"
                " created_at, project_id, vcs_repo_id)"
                " VALUES (?,?,?,?,?,?,?)",
                (new_id, org_id, src["target_name"], "queued", now(),
                 src["project_id"], repo["id"]))
            db.commit()
        finally:
            db.close()
        background_tasks.add_task(
            _rescan_vcs_clone, new_id, repo["repo_url"],
            repo.get("branch") or "main", dest, workdir, baseline)
        _audit(request, "scan.rescan", "scan", new_id,
               {"rescan_of": scan_id, "via": "vcs",
                "vcs_repo_id": repo["id"]})
        return {"scan_id": new_id, "status": "queued",
                "rescan_of": scan_id}

    detail = ("Scan sources are no longer available (deleted after "
              "the scan — zero-retention); re-upload the code or "
              "reconnect the repository to rescan.")
    if repo is not None and not repo.get("enabled"):
        detail = ("Scan sources are no longer available (deleted "
                  "after the scan — zero-retention) and the linked "
                  "repository is disabled; re-enable or reconnect it, "
                  "or re-upload the code to rescan.")
    return JSONResponse(
        {"detail": detail, "code": "sources_unavailable"},
        status_code=409)


@app.post("/api/scans/{scan_id}/ai-review")
@limiter.limit("30/minute")  # LLM calls are expensive — stricter budget
def start_ai_review(request: Request, scan_id: str, background_tasks: BackgroundTasks):
    require_role(request, "member")  # LLM calls cost money: not for viewers
    org_id = request.state.org_id
    db = get_db()
    pred, params = _scan_scope(request, "")
    scan = db.execute(f"SELECT target_dir FROM scans WHERE id=? AND {pred}",
                      (scan_id, *params)).fetchone()
    if not scan:
        db.close()
        raise HTTPException(404, "Scan not found")
    # AI reviews are the real variable cost: gate on the monthly AI quota.
    # Reserve one unit per finding still awaiting review...
    pending = db.execute(
        "SELECT COUNT(*) c FROM findings WHERE scan_id=? AND ai_verdict IS NULL",
        (scan_id,)).fetchone()["c"]
    db.close()
    # ...plus the worst case for high-risk sink auditing: one unit per
    # candidate sink (capped per scan). Discovery is AST-only, no LLM cost.
    sink_budget = 0
    sink_status = "disabled" if not sink_audit_enabled() else "skipped_no_sources"
    target_dir = scan["target_dir"]
    if sink_audit_enabled() and target_dir and os.path.isdir(target_dir):
        try:
            sink_budget = len(audit_candidates(discover_sinks(target_dir)))
            sink_status = "queued"
        except Exception:  # noqa: BLE001 - fail-soft: findings review proceeds
            sink_budget = 0
    allowed, used, quota = quota_check(org_id, "ai_review",
                                       max(pending, 1) + sink_budget)
    if not allowed:
        raise HTTPException(
            402,
            f"Monthly AI-review quota exceeded ({used}/{quota} used). "
            "Upgrade your plan to continue.",
        )
    try:
        enqueue_ai_review(scan_id, background_tasks)
    except Exception:  # noqa: BLE001 - e.g. broker unreachable
        raise HTTPException(503, "Review queue unavailable, try again shortly.")
    _audit(request, "ai_review.requested", "scan", scan_id,
           {"pending_findings": pending, "sink_budget": sink_budget})
    return {"scan_id": scan_id, "ai_review": "queued",
            "sink_audit": {"status": sink_status, "budget": sink_budget}}


@app.get("/api/audit-log")
def get_audit_log(request: Request, limit: int = 50, offset: int = 0,
                  action: str | None = None):
    """Enterprise audit trail: newest-first records for the caller's org.

    Org-scoped — a customer only ever sees their own trail. Optional
    ``action`` filter (e.g. ``scan.created``). Project-scoped keys are
    rejected: the trail covers the whole org.
    """
    require_org_scope(request)
    require_plan_feature(request, "audit-log", "Audit log")
    return read_events(request.state.org_id, limit=limit, offset=offset,
                       action=action)


@app.get("/api/audit-log/export.csv")
@limiter.limit("10/minute")
def export_audit_log_csv(request: Request, action: str | None = None):
    """CSV export of the org's audit trail (compliance handoff).

    Newest-first, up to 5,000 rows per export (use archives for deeper
    history). Same visibility as GET /api/audit-log: org-scoped, viewers
    may read; project-scoped keys are rejected. ``detail`` is embedded as
    a JSON string in its column (RFC 4180 quoting). Cells starting with
    = + - @ are prefixed with ' (formula-injection guard). Downloads as
    ``braimsec-audit-<org_id>.csv``.
    """
    require_org_scope(request)
    require_plan_feature(request, "audit-log", "Audit log")
    events = read_events(request.state.org_id, limit=5000, action=action)
    cols = ("id", "created_at", "actor", "action", "detail")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(cols)
    for e in events:
        w.writerow([_csv_cell(e.get("id", "")), _csv_cell(e.get("created_at", "")),
                    _csv_cell(e.get("actor", "")), _csv_cell(e.get("action", "")),
                    _csv_cell(json.dumps(e.get("detail") or {},
                                         ensure_ascii=False, sort_keys=True))])
    body = buf.getvalue().encode("utf-8")
    return Response(
        content=body, media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition":
                 f'attachment; filename="braimsec-audit-'
                 f'{request.state.org_id}.csv"'})



@app.post("/api/audit-log/archive")
@limiter.limit("10/minute")
async def archive_audit_log(request: Request):
    """Archive audit events older than N days (owner only).

    Body: {"older_than_days": 90} (default from BRAIMSEC_AUDIT_RETENTION_DAYS,
    default 90; minimum 1). Old rows move to a gzipped, sha256-manifested
    archive file and leave the hot table; the run itself is logged as
    ``audit_log.archived``. Owner-only: archiving deletes audit history,
    so it must never be a routine admin action. Project-scoped keys are
    rejected — the trail covers the whole org.
    """
    require_org_scope(request)
    require_role(request, "owner")
    require_plan_feature(request, "audit-log", "Audit log")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    raw_days = body.get("older_than_days")
    if raw_days is None:
        days = None
    else:
        try:
            days = int(raw_days)
        except (TypeError, ValueError):
            raise HTTPException(400, "older_than_days must be an integer")
    try:
        return archive_events(request.state.org_id, request.state.actor, days)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except RuntimeError as e:
        raise HTTPException(409, str(e))


@app.get("/api/audit-log/archives")
@limiter.limit("60/minute")
def list_audit_archives(request: Request):
    """List the org's audit archive manifests (admin and above)."""
    require_org_scope(request)
    require_role(request, "admin")
    require_plan_feature(request, "audit-log", "Audit log")
    return list_archives(request.state.org_id)


@app.get("/api/audit-log/archives/{archive_id}/verify")
@limiter.limit("60/minute")
def verify_audit_archive(request: Request, archive_id: str):
    """Re-hash an archive file against its manifest (admin and above)."""
    require_org_scope(request)
    require_role(request, "admin")
    require_plan_feature(request, "audit-log", "Audit log")
    try:
        return verify_archive(request.state.org_id, archive_id)
    except KeyError:
        raise HTTPException(404, "Archive not found")


@app.post("/api/keys")
@limiter.limit("30/minute")
async def create_api_key(request: Request):
    """Provision a new API key for the caller's org (admin and above).

    Body: {"name": "...", "role": "viewer|member|admin|owner",
           "project_id": "..." (optional)}.
    Only an 'owner' key may grant 'admin' or 'owner' — an admin can only
    mint viewer/member keys. A project-scoped key may only mint keys
    inside its own project (no scope escape). Returns the raw key ONCE;
    it is never stored and cannot be retrieved again.
    """
    require_role(request, "admin")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    name = (body.get("name") or "").strip()[:80]
    role = (body.get("role") or "member").strip()
    if role not in ROLES:
        raise HTTPException(400, f"Unknown role {role!r} (expected one of {ROLES})")
    if role_rank(role) >= role_rank("admin") and request.state.role != "owner":
        raise HTTPException(403, "Only an 'owner' key can grant 'admin'/'owner' roles")
    key_pid = getattr(request.state, "project_id", None)
    project_id = body.get("project_id")
    if key_pid:
        # Scoped key: pinned to its own project, no org-wide minting.
        # Explicit rejection (not silent re-scoping): the caller asked
        # for something this key must never create.
        if project_id != key_pid:
            raise HTTPException(
                403, "This key is scoped to its own project: pass its "
                     "project_id explicitly, org-wide minting is forbidden")
        project_id = key_pid
    try:
        raw = provision_key(request.state.org_id, name,
                            actor=request.state.actor, role=role,
                            project_id=project_id)
    except (ValueError, KeyError) as e:
        raise HTTPException(400, str(e))
    return {"key": raw, "key_prefix": raw[:8], "name": name, "role": role,
            "project_id": project_id,
            "warning": "Store this key now — it will never be shown again."}


@app.get("/api/keys")
@limiter.limit("60/minute")
def list_api_keys(request: Request):
    """List the org's API keys (admin and above). Hashes are never exposed.

    A project-scoped key sees only its own project's keys.
    """
    require_role(request, "admin")
    key_pid = getattr(request.state, "project_id", None)
    db = get_db()
    try:
        if key_pid:
            rows = db.execute(
                """SELECT id, key_prefix, name, role, project_id, created_at,
                          last_used_at, revoked FROM api_keys
                   WHERE org_id=? AND project_id=? ORDER BY created_at""",
                (request.state.org_id, key_pid)).fetchall()
        else:
            rows = db.execute(
                """SELECT id, key_prefix, name, role, project_id, created_at,
                          last_used_at, revoked FROM api_keys
                   WHERE org_id=? ORDER BY created_at""",
                (request.state.org_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        db.close()


@app.delete("/api/keys/{key_id}")
@limiter.limit("30/minute")
def delete_api_key(request: Request, key_id: str):
    """Revoke an API key (admin and above). Cannot revoke the key in use.

    A project-scoped key can only revoke keys inside its own project.
    """
    require_role(request, "admin")
    if key_id == getattr(request.state, "key_id", None):
        raise HTTPException(400, "Cannot revoke the key you are calling with")
    key_pid = getattr(request.state, "project_id", None)
    db = get_db()
    try:
        if key_pid:
            row = db.execute(
                "SELECT id FROM api_keys WHERE id=? AND org_id=? AND project_id=?",
                (key_id, request.state.org_id, key_pid)).fetchone()
        else:
            row = db.execute("SELECT id FROM api_keys WHERE id=? AND org_id=?",
                             (key_id, request.state.org_id)).fetchone()
    finally:
        db.close()
    if not row:
        raise HTTPException(404, "Key not found")
    revoke_key(key_id, actor=request.state.actor)
    return {"key_id": key_id, "revoked": True}


@app.post("/api/keys/{key_id}/rotate")
@limiter.limit("30/minute")
def rotate_api_key(request: Request, key_id: str):
    """Rotate an API key: atomically issue a replacement, revoke the old.

    A key may always rotate itself (self-service — the replacement
    inherits org, name, role and project, so no privilege changes hands).
    Rotating another key requires admin or above; project-scoped keys
    stay inside their own project. The raw replacement is returned ONCE
    and never stored. The old key dies in the same transaction, so there
    is no window with zero or two valid keys. The env-configured master
    key is not a database row and cannot be rotated here.
    """
    key_pid = getattr(request.state, "project_id", None)
    is_self = key_id == getattr(request.state, "key_id", None)
    if not is_self:
        require_role(request, "admin")
    db = get_db()
    try:
        if key_pid:
            row = db.execute(
                "SELECT id, revoked FROM api_keys"
                " WHERE id=? AND org_id=? AND project_id=?",
                (key_id, request.state.org_id, key_pid)).fetchone()
        else:
            row = db.execute(
                "SELECT id, revoked FROM api_keys WHERE id=? AND org_id=?",
                (key_id, request.state.org_id)).fetchone()
    finally:
        db.close()
    if not row:
        raise HTTPException(404, "Key not found")
    if row["revoked"]:
        raise HTTPException(400, "Key is already revoked")
    try:
        raw, new_id = rotate_key(key_id, actor=request.state.actor)
    except KeyError:
        raise HTTPException(404, "Key not found")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"key": raw, "key_id": new_id, "key_prefix": raw[:8],
            "rotated_from": key_id,
            "warning": "Store this key now — it will never be shown again."}


@app.post("/api/projects")
@limiter.limit("30/minute")
async def create_project_endpoint(request: Request):
    """Create a project inside the caller's org (admin and above).

    A project-scoped key cannot create projects — projects are an
    org-level construct.
    """
    require_role(request, "admin")
    require_org_scope(request)
    if request.state.org_id != OWNER_ORG_ID:
        plan = effective_plan(request.state.org_id)
        max_projects = plan.get("max_projects")
        if max_projects is not None and max_projects >= 0:
            current = len(list_projects(request.state.org_id))
            if current >= max_projects:
                raise HTTPException(
                    402,
                    f"Project limit reached ({current}/{max_projects} "
                    f"on the {plan.get('name') or plan.get('plan_id')} "
                    "plan). Upgrade your plan to create more projects.")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    try:
        pid = create_project(request.state.org_id, body.get("name", ""),
                             actor=request.state.actor)
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"project_id": pid, "name": (body.get("name") or "").strip()[:80]}


@app.get("/api/projects")
@limiter.limit("60/minute")
def list_projects_endpoint(request: Request):
    """List the caller's projects. A project-scoped key sees only its own."""
    pid = getattr(request.state, "project_id", None)
    projects = list_projects(request.state.org_id)
    if pid:
        projects = [p for p in projects if p["id"] == pid]
    return projects


@app.delete("/api/projects/{project_id}")
@limiter.limit("30/minute")
def delete_project_endpoint(request: Request, project_id: str):
    """Delete an empty project (admin and above, org scope).

    Refuses while scans or active keys still reference the project —
    nothing is orphaned implicitly.
    """
    require_role(request, "admin")
    require_org_scope(request)
    try:
        delete_project(request.state.org_id, project_id,
                       actor=request.state.actor)
    except KeyError:
        raise HTTPException(404, "Project not found")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"project_id": project_id, "deleted": True}


# ---------------------------------------------------------------------------
# Scheduled scans + new-findings alerts (webhooks)
# ---------------------------------------------------------------------------

def _validate_schedule_body(body: dict, partial: bool = False) -> dict:
    """Validate schedule fields; returns cleaned values. Raises 400."""
    from scheduler import (VALID_FREQUENCIES, VALID_SEVERITIES,  # noqa: E402
                           compute_next_run)
    from ssrf_guard import validate_webhook_url  # noqa: E402

    body = body or {}
    out: dict = {}

    def need(key, cond, msg):
        if key in body:
            if not cond(body[key]):
                raise HTTPException(400, f"{key}: {msg}")
            return body[key]
        if not partial:
            raise HTTPException(400, f"{key}: required")
        return None

    name = need("name", lambda v: isinstance(v, str) and 1 <= len(v.strip()) <= 80,
                "1-80 characters")
    if name is not None:
        out["name"] = name.strip()
    tp = need("target_path", lambda v: isinstance(v, str) and v.strip(),
              "non-empty string")
    if tp is not None:
        out["target_path"] = tp.strip()
    freq = need("frequency", lambda v: v in VALID_FREQUENCIES,
                f"one of {VALID_FREQUENCIES}")
    if freq is not None:
        out["frequency"] = freq
    rt = need("run_time", lambda v: isinstance(v, str),
              "HH:MM (00:00-23:59)")
    if rt is not None:
        out["run_time"] = rt.strip()
    if "weekday" in body:
        wd = body["weekday"]
        if wd is not None and not (isinstance(wd, int) and 0 <= wd <= 6):
            raise HTTPException(400, "weekday: 0=Monday..6=Sunday or null")
        out["weekday"] = wd
    elif not partial:
        out["weekday"] = None
    tz = need("timezone", lambda v: isinstance(v, str) and v.strip(),
              "IANA timezone name")
    if tz is not None:
        out["timezone"] = tz.strip()
    sev = need("alert_severity", lambda v: v in VALID_SEVERITIES,
               f"one of {VALID_SEVERITIES}")
    if sev is not None:
        out["alert_severity"] = sev
    if "webhook_url" in body or not partial:
        url = (body.get("webhook_url") or "").strip()
        if url:
            try:
                validate_webhook_url(url)
            except ValueError as e:
                raise HTTPException(400, f"webhook_url: {e}")
        # "" = webhook alerts disabled for this schedule (email-only).
        out["webhook_url"] = url
    if "enabled" in body:
        out["enabled"] = 1 if body["enabled"] else 0
    # Spec coherence: weekly needs a weekday; run_time/timezone must parse.
    freq_v = out.get("frequency")
    if freq_v == "weekly" and out.get("weekday") is None and not partial:
        raise HTTPException(400, "weekday: required for weekly schedules")
    if not partial or any(k in out for k in ("frequency", "run_time",
                                            "weekday", "timezone")):
        probe = {
            "frequency": out.get("frequency", body.get("frequency", "daily")),
            "run_time": out.get("run_time", body.get("run_time", "02:00")),
            "weekday": out.get("weekday", body.get("weekday")),
            "timezone": out.get("timezone", body.get("timezone", "UTC")),
        }
        try:
            compute_next_run(probe["frequency"], probe["run_time"],
                             probe["weekday"], probe["timezone"])
        except ValueError as e:
            raise HTTPException(400, str(e))
    return out


def _schedule_row(row) -> dict:
    return dict(row)


@app.post("/api/schedules")
@limiter.limit("30/minute")
async def create_schedule(request: Request):
    """Create a scheduled scan (member+, org scope).

    ``target_path`` must resolve inside the scan sandbox (same guard as
    ``POST /api/scans``); ``webhook_url`` is optional — when empty the
    schedule alerts by email only (see ``/api/alert-emails``).
    ``permission_confirmed: true`` is required in the JSON body: creating
    the schedule is the manual confirmation moment; the automatic runs
    it later triggers are exempt.
    """
    from scheduler import compute_next_run  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    _require_permission_confirmed(body.get("permission_confirmed"))
    spec = _validate_schedule_body(body)
    require_webhooks_feature(request, spec.get("webhook_url"))
    # Fail fast on a bad target: reuse the scan sandbox guard.
    _resolve_scan_target(spec["target_path"])
    sid = uuid.uuid4().hex[:12]
    nxt = compute_next_run(spec["frequency"], spec["run_time"],
                           spec.get("weekday"), spec["timezone"])
    db = get_db()
    db.execute(
        "INSERT INTO schedules (id, org_id, name, target_path, frequency,"
        " run_time, weekday, timezone, alert_severity, webhook_url, enabled,"
        " next_run_at, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (sid, request.state.org_id, spec["name"], spec["target_path"],
         spec["frequency"], spec["run_time"], spec.get("weekday"),
         spec["timezone"], spec["alert_severity"], spec["webhook_url"],
         spec.get("enabled", 1), nxt, now()))
    db.commit()
    db.close()
    _audit(request, "schedule.created", "schedule", sid,
           {"name": spec["name"], "frequency": spec["frequency"]})
    return {"schedule_id": sid, "next_run_at": nxt}


@app.get("/api/schedules")
@limiter.limit("60/minute")
def list_schedules(request: Request):
    """List the org's schedules (viewer+, org scope)."""
    require_org_scope(request)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM schedules WHERE org_id=? ORDER BY created_at DESC",
        (request.state.org_id,)).fetchall()
    db.close()
    return [_schedule_row(r) for r in rows]


@app.get("/api/schedules/{schedule_id}")
@limiter.limit("60/minute")
def get_schedule(request: Request, schedule_id: str):
    """Fetch one schedule (viewer+, org scope)."""
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT * FROM schedules WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    db.close()
    if not row:
        raise HTTPException(404, "Schedule not found")
    return _schedule_row(row)


@app.patch("/api/schedules/{schedule_id}")
@limiter.limit("30/minute")
async def update_schedule(request: Request, schedule_id: str):
    """Update a schedule (member+, org scope). Changing the cadence or
    timezone recomputes the next run from now."""
    from scheduler import compute_next_run  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    db = get_db()
    row = db.execute("SELECT * FROM schedules WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Schedule not found")
    sched = dict(row)
    spec = _validate_schedule_body(body, partial=True)
    if ("target_path" in spec
            and spec["target_path"] != sched.get("target_path")):
        # Pointing a schedule at a new target is a new manual choice.
        _require_permission_confirmed(body.get("permission_confirmed"))
    if spec.get("webhook_url"):
        require_webhooks_feature(request, spec["webhook_url"])
    if "target_path" in spec:
        _resolve_scan_target(spec["target_path"])
    merged = {**sched, **spec}
    if merged["frequency"] == "weekly" and merged.get("weekday") is None:
        db.close()
        raise HTTPException(400, "weekday: required for weekly schedules")
    sets, params = [], []
    for key in ("name", "target_path", "frequency", "run_time", "weekday",
                "timezone", "alert_severity", "webhook_url", "enabled"):
        if key in spec:
            sets.append(f"{key}=?")
            params.append(spec[key])
    if any(k in spec for k in ("frequency", "run_time", "weekday",
                               "timezone")):
        nxt = compute_next_run(merged["frequency"], merged["run_time"],
                               merged.get("weekday"), merged["timezone"])
        sets.append("next_run_at=?")
        params.append(nxt)
    if sets:
        params.extend([schedule_id, request.state.org_id])
        db.execute(f"UPDATE schedules SET {', '.join(sets)}"
                   " WHERE id=? AND org_id=?", params)
        db.commit()
    db.close()
    _audit(request, "schedule.updated", "schedule", schedule_id,
           {"fields": sorted(spec.keys())})
    return get_schedule(request, schedule_id)


@app.delete("/api/schedules/{schedule_id}")
@limiter.limit("30/minute")
def delete_schedule(request: Request, schedule_id: str):
    """Delete a schedule and its notification history (member+, org scope)."""
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT id FROM schedules WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Schedule not found")
    db.execute("DELETE FROM notifications WHERE schedule_id=?", (schedule_id,))
    db.execute("DELETE FROM schedules WHERE id=?", (schedule_id,))
    db.commit()
    db.close()
    _audit(request, "schedule.deleted", "schedule", schedule_id, {})
    return {"schedule_id": schedule_id, "deleted": True}


@app.post("/api/schedules/{schedule_id}/run")
@limiter.limit("10/minute")
def run_schedule_endpoint(request: Request, schedule_id: str):
    """Trigger one immediate run of an enabled schedule (member+).

    The regular cadence is untouched: ``next_run_at`` keeps its value.
    """
    from scheduler import run_schedule_now  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT id FROM schedules WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    db.close()
    if not row:
        raise HTTPException(404, "Schedule not found")
    try:
        scan_id = run_schedule_now(schedule_id)
    except ValueError as e:
        raise HTTPException(400, str(e))
    except KeyError:
        raise HTTPException(404, "Schedule not found")
    _audit(request, "schedule.run", "schedule", schedule_id,
           {"scan_id": scan_id})
    return {"schedule_id": schedule_id, "scan_id": scan_id, "status": "queued"}



# ---------------------------------------------------------------------------
# VCS integration: scan on push (GitHub / GitLab)
# ---------------------------------------------------------------------------

def _serialize_vcs_repo(row: dict) -> dict:
    """Repo row for API responses — never exposes secret material.

    The GitHub PAT itself is never returned; ``pr_comments_enabled``
    reports whether one is stored.
    """
    return {
        "id": row["id"],
        "provider": row["provider"],
        "repo_url": row["repo_url"],
        "full_name": row["full_name"],
        "branch": row["branch"],
        "project_id": row["project_id"],
        "webhook_url": row["webhook_url"],
        "alert_severity": row["alert_severity"],
        "enabled": bool(row["enabled"]),
        "pr_comments_enabled": bool(row.get("github_token_enc")),
        "mr_comments_enabled": bool(row.get("gitlab_token_enc")),
        "connected_via_oauth": bool(row.get("connection_id")),
        "webhook_installed": bool(row.get("webhook_id")),
        "last_scan_id": row["last_scan_id"],
        "prev_scan_id": row["prev_scan_id"],
        "last_scan_at": row["last_scan_at"],
        "last_error": row["last_error"],
        "created_at": row["created_at"],
    }


def _validate_vcs_body(body: dict) -> dict:
    """Validate repo registration/update fields. Returns a clean spec dict."""
    from ssrf_guard import validate_webhook_url  # noqa: E402
    from vcs import (VCS_PROVIDERS, validate_branch, validate_github_token,
                     validate_gitlab_token, validate_repo_url)  # noqa: E402
    provider = (body.get("provider") or "").strip().lower()
    if provider not in VCS_PROVIDERS:
        raise HTTPException(
            400, f"Unknown provider {provider!r} (expected github|gitlab)")
    try:
        repo_url = validate_repo_url(body.get("repo_url") or "")
    except ValueError as e:
        raise HTTPException(400, str(e))
    branch = (body.get("branch") or "main").strip()
    try:
        validate_branch(branch)
    except ValueError as e:
        raise HTTPException(400, str(e))
    severity = (body.get("alert_severity") or "warning").strip()
    if severity not in ("note", "warning", "error"):
        raise HTTPException(400, "alert_severity must be note|warning|error")
    webhook_url = (body.get("webhook_url") or "").strip()
    if webhook_url:
        try:
            webhook_url = validate_webhook_url(webhook_url)
        except ValueError as e:
            raise HTTPException(400, f"webhook_url: {e}")
    # "" = webhook alerts disabled for this repo (email-only).
    # github_token is optional and write-only: a GitHub PAT that enables
    # automatic scan comments on pull requests targeting the watched
    # branch. Stored encrypted, never returned by the API.
    github_token = None
    if "github_token" in body and body["github_token"] is not None:
        try:
            github_token = validate_github_token(body["github_token"])
        except ValueError as e:
            raise HTTPException(400, str(e))
    # gitlab_token mirrors github_token for MR comments (write-only).
    gitlab_token = None
    if "gitlab_token" in body and body["gitlab_token"] is not None:
        try:
            gitlab_token = validate_gitlab_token(body["gitlab_token"])
        except ValueError as e:
            raise HTTPException(400, str(e))
    return {"provider": provider, "repo_url": repo_url, "branch": branch,
            "alert_severity": severity, "webhook_url": webhook_url,
            "github_token": github_token,
            "gitlab_token": gitlab_token}


def _resolve_vcs_project(request: Request, body: dict) -> str | None:
    """Project scoping for VCS repos (mirrors scan/key creation)."""
    key_pid = getattr(request.state, "project_id", None)
    project_id = body.get("project_id")
    if key_pid:
        if project_id and project_id != key_pid:
            raise HTTPException(
                403, "This key is scoped to its own project")
        return key_pid
    if project_id:
        db = get_db()
        row = db.execute("SELECT id FROM projects WHERE id=? AND org_id=?",
                         (project_id, request.state.org_id)).fetchone()
        db.close()
        if not row:
            raise HTTPException(400, "Unknown project_id for this org")
    return project_id


def _vcs_receiver_url(provider: str) -> str:
    base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    return f"{base}/api/webhooks/{provider}" if base else f"/api/webhooks/{provider}"


@app.post("/api/vcs/repos")
@limiter.limit("30/minute")
async def create_vcs_repo(request: Request):
    """Register a repo for scan-on-push (member+, org scope).

    Returns the repo plus the one-time ``webhook_secret`` and the
    ``receiver_url`` to paste into the provider's webhook settings.
    Optional ``github_token`` (a GitHub PAT) enables automatic scan
    comments on pull requests targeting the watched branch; it is
    write-only and never returned.
    """
    from vcs import encrypt_secret, generate_webhook_secret, hash_secret  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    spec = _validate_vcs_body(body)
    require_webhooks_feature(request, spec.get("webhook_url"))
    project_id = _resolve_vcs_project(request, body)
    full_name = (body.get("full_name") or "").strip()[:200]
    if not full_name:
        # Derive from the URL path when the caller doesn't supply it
        # (keeps nested GitLab groups: a/b/c).
        full_name = "/".join(spec["repo_url"].split("/")[3:])
    rid = uuid.uuid4().hex[:12]
    secret = generate_webhook_secret()
    enc = encrypt_secret(secret) if spec["provider"] == "github" else None
    token_enc = (encrypt_secret(spec["github_token"])
                 if spec["github_token"] else None)
    gl_token_enc = (encrypt_secret(spec["gitlab_token"])
                    if spec["gitlab_token"] else None)
    db = get_db()
    try:
        db.execute(
            "INSERT INTO vcs_repos (id, org_id, project_id, provider,"
            " repo_url, full_name, branch, webhook_secret_hash,"
            " webhook_secret_enc, github_token_enc, gitlab_token_enc,"
            " webhook_url, alert_severity, created_at)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (rid, request.state.org_id, project_id, spec["provider"],
             spec["repo_url"], full_name, spec["branch"],
             hash_secret(secret), enc, token_enc, gl_token_enc,
             spec["webhook_url"], spec["alert_severity"], now()))
        db.commit()
        row = db.execute("SELECT * FROM vcs_repos WHERE id=?",
                         (rid,)).fetchone()
    except sqlite3.IntegrityError:
        db.close()
        raise HTTPException(409, "This repo is already registered for this org")
    db.close()
    _audit(request, "vcs.repo.created", "vcs_repo", rid,
           {"provider": spec["provider"], "repo_url": spec["repo_url"],
            "branch": spec["branch"], "project_id": project_id})
    out = _serialize_vcs_repo(dict(row))
    out["webhook_secret"] = secret
    out["receiver_url"] = _vcs_receiver_url(spec["provider"])
    out["warning"] = ("Store this secret now — it will never be shown again."
                      " Paste it as the webhook secret in your provider.")
    return out


@app.get("/api/vcs/repos")
@limiter.limit("60/minute")
def list_vcs_repos(request: Request):
    """List the org's registered repos (viewer+, org scope)."""
    require_org_scope(request)
    key_pid = getattr(request.state, "project_id", None)
    db = get_db()
    if key_pid:
        rows = db.execute(
            "SELECT * FROM vcs_repos WHERE org_id=? AND project_id=?"
            " ORDER BY created_at DESC",
            (request.state.org_id, key_pid)).fetchall()
    else:
        rows = db.execute(
            "SELECT * FROM vcs_repos WHERE org_id=? ORDER BY created_at DESC",
            (request.state.org_id,)).fetchall()
    db.close()
    return [_serialize_vcs_repo(dict(r)) for r in rows]


@app.get("/api/vcs/repos/{repo_id}")
@limiter.limit("60/minute")
def get_vcs_repo(request: Request, repo_id: str):
    """Repo detail incl. last scan summary (viewer+, org scope)."""
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT * FROM vcs_repos WHERE id=? AND org_id=?",
                     (repo_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Repo not found")
    repo = dict(row)
    scan = None
    if repo["last_scan_id"]:
        s = db.execute(
            "SELECT id, status, total_findings, finished_at, commit_sha,"
            " target_name, error FROM scans WHERE id=?",
            (repo["last_scan_id"],)).fetchone()
        if s:
            scan = dict(s)
    db.close()
    out = _serialize_vcs_repo(repo)
    out["last_scan"] = scan
    return out


@app.patch("/api/vcs/repos/{repo_id}")
@limiter.limit("30/minute")
async def update_vcs_repo(request: Request, repo_id: str):
    """Update branch / webhook_url / alert_severity / enabled / github_token
    (member+). ``github_token`` is write-only: a GitHub PAT that enables
    automatic scan comments on pull requests; it is stored encrypted and
    never returned (responses carry ``pr_comments_enabled`` instead).
    """
    from ssrf_guard import validate_webhook_url  # noqa: E402
    from vcs import encrypt_secret, validate_branch, validate_github_token, validate_gitlab_token  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    db = get_db()
    row = db.execute("SELECT * FROM vcs_repos WHERE id=? AND org_id=?",
                     (repo_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Repo not found")
    repo = dict(row)
    updates, params = [], []
    if "branch" in body:
        try:
            branch = validate_branch((body["branch"] or "").strip())
        except ValueError as e:
            db.close()
            raise HTTPException(400, str(e))
        updates.append("branch=?")
        params.append(branch)
    if "webhook_url" in body:
        url = (body["webhook_url"] or "").strip()
        if url:
            require_webhooks_feature(request, url)
            try:
                url = validate_webhook_url(url)
            except ValueError as e:
                db.close()
                raise HTTPException(400, f"webhook_url: {e}")
        # "" disables webhook alerts (email-only repo).
        updates.append("webhook_url=?")
        params.append(url)
    if "alert_severity" in body:
        sev = (body["alert_severity"] or "").strip()
        if sev not in ("note", "warning", "error"):
            db.close()
            raise HTTPException(400, "alert_severity must be note|warning|error")
        updates.append("alert_severity=?")
        params.append(sev)
    if "enabled" in body:
        updates.append("enabled=?")
        params.append(1 if body["enabled"] else 0)
    if "github_token" in body:
        try:
            token = validate_github_token(body["github_token"])
        except ValueError as e:
            db.close()
            raise HTTPException(400, str(e))
        updates.append("github_token_enc=?")
        params.append(encrypt_secret(token))
    if "gitlab_token" in body:
        try:
            gl_token = validate_gitlab_token(body["gitlab_token"])
        except ValueError as e:
            db.close()
            raise HTTPException(400, str(e))
        updates.append("gitlab_token_enc=?")
        params.append(encrypt_secret(gl_token))
    if not updates:
        db.close()
        raise HTTPException(400, "Nothing to update")
    params.append(repo_id)
    db.execute(f"UPDATE vcs_repos SET {', '.join(updates)} WHERE id=?", params)
    db.commit()
    row = db.execute("SELECT * FROM vcs_repos WHERE id=?", (repo_id,)).fetchone()
    db.close()
    _audit(request, "vcs.repo.updated", "vcs_repo", repo_id,
           {"updated": [u.split("=")[0] for u in updates]})
    return _serialize_vcs_repo(dict(row))


@app.delete("/api/vcs/repos/{repo_id}")
@limiter.limit("30/minute")
def delete_vcs_repo(request: Request, repo_id: str):
    """Delete a repo and its notification/PR-scan history (member+, org scope).

    Scans stay (org audit data); only the repo link is removed.
    """
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT id FROM vcs_repos WHERE id=? AND org_id=?",
                     (repo_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Repo not found")
    db.execute("DELETE FROM notifications WHERE vcs_repo_id=?", (repo_id,))
    db.execute("DELETE FROM pr_scans WHERE repo_id=?", (repo_id,))
    db.execute("DELETE FROM vcs_repos WHERE id=?", (repo_id,))
    db.commit()
    db.close()
    _audit(request, "vcs.repo.deleted", "vcs_repo", repo_id, {})
    return {"repo_id": repo_id, "deleted": True}


@app.post("/api/vcs/repos/{repo_id}/rotate-secret")
@limiter.limit("30/minute")
def rotate_vcs_secret(request: Request, repo_id: str):
    """Issue a new webhook secret (member+). Shown once; update the provider."""
    from vcs import encrypt_secret, generate_webhook_secret, hash_secret  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT * FROM vcs_repos WHERE id=? AND org_id=?",
                     (repo_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Repo not found")
    repo = dict(row)
    secret = generate_webhook_secret()
    enc = encrypt_secret(secret) if repo["provider"] == "github" else None
    db.execute("UPDATE vcs_repos SET webhook_secret_hash=?,"
               " webhook_secret_enc=? WHERE id=?",
               (hash_secret(secret), enc, repo_id))
    db.commit()
    db.close()
    _audit(request, "vcs.repo.secret_rotated", "vcs_repo", repo_id, {})
    return {"repo_id": repo_id,
            "webhook_secret": secret,
            "receiver_url": _vcs_receiver_url(repo["provider"]),
            "warning": "Store this secret now — it will never be shown again."}


# --- OAuth account linking (GitHub/GitLab continuous integration) ---
# Needs an OAuth App registered by the platform owner; until the
# BRAIMSEC_{GITHUB,GITLAB}_CLIENT_ID/SECRET env vars are set, start
# returns 503 and status reports configured=false (manual webhooks keep
# working). Tokens are stored encrypted and never returned.

@app.get("/api/vcs/connections")
@limiter.limit("60/minute")
def vcs_connections_status(request: Request):
    """Per-provider link status (viewer+, org scope; no secrets)."""
    import vcs_oauth  # noqa: E402
    require_org_scope(request)
    return vcs_oauth.status(request.state.org_id)


@app.post("/api/vcs/oauth/{provider}/start")
@limiter.limit("10/minute")
def vcs_oauth_start(request: Request, provider: str):
    """Begin account linking: returns the provider authorize URL.

    503 when the platform OAuth App is not configured yet (member+).
    """
    import vcs_oauth  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        url = vcs_oauth.start(request.state.org_id, provider)
    except vcs_oauth.OAuthError as e:
        raise HTTPException(e.status, str(e))
    return {"authorize_url": url}


@app.get("/api/vcs/oauth/{provider}/callback")
@limiter.limit("10/minute")
def vcs_oauth_callback(request: Request, provider: str,
                       code: str = "", state: str = ""):
    """Public provider redirect; the one-time state binds the org.

    On success the browser lands back on the dashboard VCS view.
    """
    import vcs_oauth  # noqa: E402
    from fastapi.responses import RedirectResponse  # noqa: E402
    try:
        result = vcs_oauth.complete(provider, code, state)
    except vcs_oauth.OAuthError as e:
        raise HTTPException(e.status, str(e))
    log_event(result["org_id"], "system", "vcs.oauth.connected",
              "vcs_connection", provider, {"login": result["login"]})
    return RedirectResponse(url=f"/?vcs_connected={provider}",
                            status_code=302)


@app.get("/api/vcs/connections/{provider}/repos")
@limiter.limit("30/minute")
def vcs_connection_repos(request: Request, provider: str):
    """Repos visible to the connected account (member+, org scope)."""
    import vcs_oauth  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        repos = vcs_oauth.list_remote_repos(request.state.org_id, provider)
    except vcs_oauth.OAuthError as e:
        raise HTTPException(e.status, str(e))
    return {"repos": repos}


@app.post("/api/vcs/connections/{provider}/repos/select")
@limiter.limit("10/minute")
async def vcs_connection_select(request: Request, provider: str):
    """Connect chosen repos: creates rows + installs webhooks (member+).

    Body: {"provider_repo_ids": [...]}. Only repos visible to the
    connected account can be selected. Per-repo results are returned.
    """
    import vcs_oauth  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    try:
        results = vcs_oauth.select_repos(
            request.state.org_id, provider,
            body.get("provider_repo_ids"),
            _vcs_receiver_url(provider.strip().lower()))
    except vcs_oauth.OAuthError as e:
        raise HTTPException(e.status, str(e))
    _audit(request, "vcs.oauth.repos_selected", "vcs_connection", provider,
           {"results": [{"full_name": r.get("full_name"),
                         "status": r.get("status")} for r in results]})
    return {"results": results}


@app.delete("/api/vcs/connections/{provider}")
@limiter.limit("10/minute")
def vcs_connection_delete(request: Request, provider: str):
    """Disconnect the account (member+). Linked repos stay registered."""
    import vcs_oauth  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        removed = vcs_oauth.disconnect(request.state.org_id, provider)
    except vcs_oauth.OAuthError as e:
        raise HTTPException(e.status, str(e))
    _audit(request, "vcs.oauth.disconnected", "vcs_connection", provider,
           {"removed": removed})
    return {"disconnected": removed}


def _handle_vcs_webhook(provider: str, raw: bytes, headers, payload: dict,
                        background_tasks: BackgroundTasks):
    """Shared receiver logic for GitHub and GitLab (public, rate-limited).

    Returns (status_code, body). Never raises for business outcomes.
    """
    from tasks import enqueue_vcs_ingest  # noqa: E402
    from vcs import (decrypt_secret, find_repos, parse_github_push,
                     parse_gitlab_push, scan_exists_for_commit,
                     verify_github_signature, verify_gitlab_token)  # noqa: E402

    def _verified_repo(candidates):
        """First repo whose secret verifies this request (multi-org safe)."""
        for cand in candidates:
            if provider == "github":
                enc = cand.get("webhook_secret_enc")
                if enc and verify_github_signature(
                        raw, headers.get("X-Hub-Signature-256"),
                        decrypt_secret(enc)):
                    return cand
            elif verify_gitlab_token(headers.get("X-Gitlab-Token"),
                                     cand["webhook_secret_hash"]):
                return cand
        return None

    if provider == "github":
        parsed = parse_github_push(payload, headers.get("X-GitHub-Event", ""))
    else:
        parsed = parse_gitlab_push(payload, headers.get("X-Gitlab-Event"))
    if parsed is None:
        return 200, {"ok": True, "ignored": "not a push event"}
    if parsed["type"] == "ignore":
        return 200, {"ok": True, "ignored": parsed["reason"]}

    # Locate candidate repos first (the signature needs a secret to verify).
    candidates = find_repos(provider, parsed.get("clone_url") or "")
    if not candidates:
        return 200, {"ok": True, "ignored": "unknown repository"}
    repo = _verified_repo(candidates)
    if repo is None:
        log.warning("vcs webhook: bad signature/token for %s",
                    parsed.get("clone_url"))
        return 400, {"ok": False, "error": "invalid signature"}
    if parsed["type"] == "ping":
        # GitHub ping: acknowledge only when it verifiably belongs to us.
        return 200, {"ok": True, "pong": True}
    if not repo["enabled"]:
        return 200, {"ok": True, "ignored": "repository disabled"}
    if parsed["type"] == "pull_request":
        return _handle_vcs_pr_webhook(repo, parsed, background_tasks)
    if parsed["branch"] != repo["branch"]:
        return 200, {"ok": True,
                     "ignored": f"branch '{parsed['branch']}' not watched"}
    if scan_exists_for_commit(repo["id"], parsed["sha"]):
        return 200, {"ok": True, "deduped": True}
    mode = enqueue_vcs_ingest(repo["id"], parsed["sha"], background_tasks)
    log.info("vcs webhook: push %s@%s queued via %s",
             repo["full_name"], parsed["sha"][:8], mode)
    return 202, {"ok": True, "queued": True, "commit": parsed["sha"][:12]}


def _handle_vcs_pr_webhook(repo: dict, parsed: dict,
                           background_tasks: BackgroundTasks):
    """Pull-request receiver: scan the PR head commit for the comment bot.

    Only PRs whose *base* branch is the watched branch are ingested; the
    head is cloned from ``head_clone_url`` (public repos only, possibly a
    fork). Returns (status_code, body).
    """
    from tasks import enqueue_vcs_ingest  # noqa: E402
    from vcs import scan_exists_for_commit  # noqa: E402

    base = parsed["base_ref"]
    if base != repo["branch"]:
        return 200, {"ok": True,
                     "ignored": f"base branch '{base}' not watched"}
    sha = parsed["head_sha"]
    if scan_exists_for_commit(repo["id"], sha):
        return 200, {"ok": True, "deduped": True}
    mode = enqueue_vcs_ingest(repo["id"], sha, background_tasks,
                              pr_number=parsed["pr_number"],
                              clone_url=parsed["head_clone_url"],
                              head_ref=parsed["head_ref"])
    log.info("vcs webhook: PR #%s %s@%s queued via %s",
             parsed["pr_number"], repo["full_name"], sha[:8], mode)
    return 202, {"ok": True, "queued": True, "commit": sha[:12],
                 "pr_number": parsed["pr_number"]}


@app.post("/api/webhooks/github")
@limiter.limit("60/minute")
async def github_webhook(request: Request, background_tasks: BackgroundTasks):
    """Public GitHub push receiver (rate-limited, HMAC-verified)."""
    raw = await request.body()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001 - malformed JSON
        return JSONResponse({"ok": False, "error": "invalid JSON"},
                            status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "error": "invalid JSON"},
                            status_code=400)
    code, body = _handle_vcs_webhook("github", raw, request.headers, payload,
                                     background_tasks)
    return JSONResponse(body, status_code=code)


@app.post("/api/webhooks/gitlab")
@limiter.limit("60/minute")
async def gitlab_webhook(request: Request, background_tasks: BackgroundTasks):
    """Public GitLab push receiver (rate-limited, token-verified)."""
    raw = await request.body()
    try:
        payload = json.loads(raw.decode("utf-8"))
    except Exception:  # noqa: BLE001 - malformed JSON
        return JSONResponse({"ok": False, "error": "invalid JSON"},
                            status_code=400)
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "error": "invalid JSON"},
                            status_code=400)
    code, body = _handle_vcs_webhook("gitlab", raw, request.headers, payload,
                                     background_tasks)
    return JSONResponse(body, status_code=code)



@app.get("/api/notifications")
@limiter.limit("60/minute")
def list_notifications(request: Request, schedule_id: str | None = None,
                       vcs_repo_id: str | None = None,
                       report_schedule_id: str | None = None,
                       channel: str | None = None, event: str | None = None,
                       status: str | None = None,
                       limit: int = 50):
    """Alert delivery log (viewer+, org scope). Newest first.

    Optional filters: ``channel`` (webhook|email|telegram|slack|teams),
    ``event`` (schedule.alert|schedule.failed|vcs.alert|vcs.failed),
    ``status`` (sent|failed|skipped). Unknown values -> 400.
    """
    require_org_scope(request)
    limit = max(1, min(limit, 200))
    _channels = {"webhook", "email", "telegram", "slack", "teams"}
    _events = {"schedule.alert", "schedule.failed", "vcs.alert", "vcs.failed",
               "cert.expiry", "uptime.down", "uptime.recovered"}
    _statuses = {"sent", "failed", "skipped"}
    if channel is not None and channel not in _channels:
        raise HTTPException(400, f"Unknown channel (one of: "
                                 f"{','.join(sorted(_channels))})")
    if event is not None and event not in _events:
        raise HTTPException(400, f"Unknown event (one of: "
                                 f"{','.join(sorted(_events))})")
    if status is not None and status not in _statuses:
        raise HTTPException(400, f"Unknown status (one of: "
                                 f"{','.join(sorted(_statuses))})")
    conds = ["org_id=?"]
    args: list = [request.state.org_id]
    if schedule_id:
        conds.append("schedule_id=?")
        args.append(schedule_id)
    elif vcs_repo_id:
        conds.append("vcs_repo_id=?")
        args.append(vcs_repo_id)
    elif report_schedule_id:
        conds.append("report_schedule_id=?")
        args.append(report_schedule_id)
    for col, val in (("channel", channel), ("event", event),
                     ("status", status)):
        if val is not None:
            conds.append(f"{col}=?")
            args.append(val)
    args.append(limit)
    db = get_db()
    rows = db.execute(
        f"SELECT * FROM notifications WHERE {' AND '.join(conds)}"
        " ORDER BY id DESC LIMIT ?",
        args).fetchall()
    db.close()
    return [dict(r) for r in rows]


@app.post("/api/notifications/{notif_id}/resend")
@limiter.limit("10/minute")
def resend_notification_endpoint(request: Request, notif_id: int):
    """Resend a failed alert notification (member+, org scope).

    Webhook rows replay the stored payload exactly; telegram/email rows
    rebuild the message from the same scan's findings. Slack/Teams rows
    cannot be resent (masked destination) -> 409.
    """
    require_role(request, "member")  # resending fires an external alert
    from resend_alerts import ResendError, resend_notification  # noqa: E402
    db = get_db()
    try:
        try:
            result = resend_notification(db, notif_id,
                                         request.state.org_id,
                                         request.state.actor)
        except ResendError as e:
            raise HTTPException(e.status_code, e.message)
        return result
    finally:
        db.close()


# TLS certificate expiry monitoring (per-org). Domains are probed by the
# beat worker (~daily); an expiring cert fans out to every alert channel
# the org configured and is logged as event='cert.expiry'.
# ---------------------------------------------------------------------------

@app.get("/api/cert-domains")
@limiter.limit("60/minute")
async def list_cert_domains(request: Request):
    """List monitored TLS domains with their last check state (viewer+)."""
    require_org_scope(request)
    from cert_monitor import list_domains  # noqa: E402
    db = get_db()
    try:
        return list_domains(db, request.state.org_id)
    finally:
        db.close()


@app.post("/api/cert-domains")
@limiter.limit("10/minute")
async def add_cert_domain(request: Request):
    """Register a hostname for TLS expiry monitoring (member+).

    The domain is probed immediately so the caller sees its live state.
    """
    require_role(request, "member")
    from cert_monitor import add_domain, check_domain  # noqa: E402
    body = await request.json()
    require_webhooks_feature(request, body.get("webhook_url"))
    db = get_db()
    try:
        try:
            row = add_domain(db, request.state.org_id,
                             body.get("hostname", ""),
                             int(body.get("port", 443)),
                             int(body.get("warn_days", 14)),
                             body.get("webhook_url", "") or "")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "cert_domain.added",
                  detail={"domain_id": row["id"],
                          "hostname": row["hostname"], "port": row["port"]},
                  db=db)
        db.commit()
        # Immediate first probe (best-effort; never fails the request).
        state = check_domain(db, row)
        row = dict(db.execute("SELECT * FROM cert_domains WHERE id=?",
                              (row["id"],)).fetchone())
        row["_live"] = state
        return row
    finally:
        db.close()


@app.patch("/api/cert-domains/{domain_id}")
@limiter.limit("30/minute")
async def update_cert_domain(request: Request, domain_id: int):
    """Update warn_days / webhook_url / enabled (member+)."""
    require_role(request, "member")
    body = await request.json()
    require_webhooks_feature(request, body.get("webhook_url"))
    db = get_db()
    try:
        row = db.execute("SELECT * FROM cert_domains WHERE id=? AND org_id=?",
                         (domain_id, request.state.org_id)).fetchone()
        if row is None:
            raise HTTPException(404, "domain not found")
        sets, args = [], []
        if "warn_days" in body:
            wd = int(body["warn_days"])
            if not (1 <= wd <= 90):
                raise HTTPException(400, "warn_days must be 1..90")
            sets.append("warn_days=?")
            args.append(wd)
        if "webhook_url" in body:
            sets.append("webhook_url=?")
            args.append(body["webhook_url"] or "")
        if "enabled" in body:
            sets.append("enabled=?")
            args.append(1 if body["enabled"] else 0)
        if not sets:
            raise HTTPException(400, "nothing to update")
        args.append(domain_id)
        db.execute(f"UPDATE cert_domains SET {', '.join(sets)} WHERE id=?",
                   args)
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "cert_domain.updated",
                  detail={"domain_id": domain_id,
                          "fields": [s.split("=")[0] for s in sets]},
                  db=db)
        db.commit()
        return dict(db.execute("SELECT * FROM cert_domains WHERE id=?",
                               (domain_id,)).fetchone())
    finally:
        db.close()


@app.delete("/api/cert-domains/{domain_id}")
@limiter.limit("30/minute")
async def delete_cert_domain(request: Request, domain_id: int):
    """Stop monitoring a domain (member+)."""
    require_role(request, "member")
    db = get_db()
    try:
        row = db.execute("SELECT * FROM cert_domains WHERE id=? AND org_id=?",
                         (domain_id, request.state.org_id)).fetchone()
        if row is None:
            raise HTTPException(404, "domain not found")
        db.execute("DELETE FROM cert_domains WHERE id=?", (domain_id,))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "cert_domain.removed",
                  detail={"domain_id": domain_id,
                          "hostname": row["hostname"]},
                  db=db)
        db.commit()
        return {"deleted": domain_id}
    finally:
        db.close()


@app.post("/api/cert-domains/{domain_id}/check")
@limiter.limit("10/minute")
async def check_cert_domain_now(request: Request, domain_id: int):
    """Probe a domain right now (member+). Alert fires if due."""
    require_role(request, "member")
    from cert_monitor import check_domain  # noqa: E402
    db = get_db()
    try:
        row = db.execute("SELECT * FROM cert_domains WHERE id=? AND org_id=?",
                         (domain_id, request.state.org_id)).fetchone()
        if row is None:
            raise HTTPException(404, "domain not found")
        state = check_domain(db, dict(row))
        row = dict(db.execute("SELECT * FROM cert_domains WHERE id=?",
                              (domain_id,)).fetchone())
        row["_live"] = state
        return row
    finally:
        db.close()


# HTTP(S) uptime monitoring (per-org). Targets are probed by the beat
# worker (each at most every check_interval_s); a down alert fires after 2
# consecutive failures and a recovered alert on the first success after a
# down alert. Both fan out to every channel the org configured.
# ---------------------------------------------------------------------------

@app.get("/api/uptime-targets")
@limiter.limit("60/minute")
async def list_uptime_targets(request: Request):
    """List uptime targets with their last check state (viewer+)."""
    require_org_scope(request)
    from uptime_monitor import list_targets  # noqa: E402
    db = get_db()
    try:
        return list_targets(db, request.state.org_id)
    finally:
        db.close()


@app.post("/api/uptime-targets")
@limiter.limit("10/minute")
async def add_uptime_target(request: Request):
    """Register a URL for uptime monitoring (member+).

    The target is probed immediately so the caller sees its live state.
    """
    require_role(request, "member")
    from uptime_monitor import add_target, check_target  # noqa: E402
    body = await request.json()
    require_webhooks_feature(request, body.get("webhook_url"))
    db = get_db()
    try:
        try:
            es = body.get("expected_status")
            es = int(es) if es is not None else None
            lw = body.get("latency_warn_ms")
            lw = int(lw) if lw is not None else None
            row = add_target(
                db, request.state.org_id, body.get("hostname", ""),
                int(body.get("port", 443)), body.get("path", "/") or "/",
                bool(body.get("use_https", True)), es,
                body.get("keyword", "") or "",
                int(body.get("check_interval_s", 300)),
                body.get("webhook_url", "") or "",
                latency_warn_ms=lw)
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "uptime_target.added",
                  detail={"target_id": row["id"],
                          "hostname": row["hostname"],
                          "path": row["path"]},
                  db=db)
        db.commit()
        state = check_target(db, row)
        row = dict(db.execute("SELECT * FROM uptime_targets WHERE id=?",
                              (row["id"],)).fetchone())
        row["_live"] = state
        return row
    finally:
        db.close()


@app.patch("/api/uptime-targets/{target_id}")
@limiter.limit("30/minute")
async def update_uptime_target(request: Request, target_id: int):
    """Update keyword / expected_status / interval / webhook_url / enabled /
    latency_warn_ms."""
    require_role(request, "member")
    from uptime_monitor import validate_latency_warn_ms  # noqa: E402
    body = await request.json()
    require_webhooks_feature(request, body.get("webhook_url"))
    db = get_db()
    try:
        row = db.execute("SELECT * FROM uptime_targets WHERE id=? AND org_id=?",
                         (target_id, request.state.org_id)).fetchone()
        if row is None:
            raise HTTPException(404, "target not found")
        sets, args = [], []
        if "keyword" in body:
            kw = body["keyword"] or ""
            if len(kw) > 200:
                raise HTTPException(400, "keyword too long (max 200)")
            sets.append("keyword=?")
            args.append(kw)
        if "expected_status" in body:
            es = body["expected_status"]
            if es is not None and not (100 <= int(es) <= 599):
                raise HTTPException(400, "expected_status must be 100..599")
            sets.append("expected_status=?")
            args.append(es)
        if "latency_warn_ms" in body:
            try:
                lw = validate_latency_warn_ms(body["latency_warn_ms"])
            except ValueError as e:
                raise HTTPException(400, str(e))
            sets.append("latency_warn_ms=?")
            args.append(lw)
        if "check_interval_s" in body:
            iv = int(body["check_interval_s"])
            if not (60 <= iv <= 3600):
                raise HTTPException(400, "check_interval_s must be 60..3600")
            sets.append("check_interval_s=?")
            args.append(iv)
        if "webhook_url" in body:
            sets.append("webhook_url=?")
            args.append(body["webhook_url"] or "")
        if "enabled" in body:
            sets.append("enabled=?")
            args.append(1 if body["enabled"] else 0)
        if not sets:
            raise HTTPException(400, "nothing to update")
        args.append(target_id)
        db.execute(f"UPDATE uptime_targets SET {', '.join(sets)} WHERE id=?",
                   args)
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "uptime_target.updated",
                  detail={"target_id": target_id,
                          "fields": [s.split("=")[0] for s in sets]},
                  db=db)
        db.commit()
        return dict(db.execute("SELECT * FROM uptime_targets WHERE id=?",
                               (target_id,)).fetchone())
    finally:
        db.close()


@app.delete("/api/uptime-targets/{target_id}")
@limiter.limit("30/minute")
async def delete_uptime_target(request: Request, target_id: int):
    """Stop monitoring a target (member+)."""
    require_role(request, "member")
    db = get_db()
    try:
        row = db.execute("SELECT * FROM uptime_targets WHERE id=? AND org_id=?",
                         (target_id, request.state.org_id)).fetchone()
        if row is None:
            raise HTTPException(404, "target not found")
        db.execute("DELETE FROM uptime_targets WHERE id=?", (target_id,))
        db.execute("DELETE FROM uptime_daily WHERE target_id=?",
                   (target_id,))
        db.execute("UPDATE incidents SET target_id=NULL WHERE target_id=?",
                   (target_id,))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "uptime_target.removed",
                  detail={"target_id": target_id,
                          "hostname": row["hostname"]},
                  db=db)
        db.commit()
        return {"deleted": target_id}
    finally:
        db.close()


@app.post("/api/uptime-targets/{target_id}/check")
@limiter.limit("10/minute")
async def check_uptime_target_now(request: Request, target_id: int):
    """Probe a target right now (member+). Alerts fire per the rules."""
    require_role(request, "member")
    from uptime_monitor import check_target  # noqa: E402
    db = get_db()
    try:
        row = db.execute("SELECT * FROM uptime_targets WHERE id=? AND org_id=?",
                         (target_id, request.state.org_id)).fetchone()
        if row is None:
            raise HTTPException(404, "target not found")
        state = check_target(db, dict(row))
        row = dict(db.execute("SELECT * FROM uptime_targets WHERE id=?",
                              (target_id,)).fetchone())
        row["_live"] = state
        return row
    finally:
        db.close()


# Email alert recipients (per-org). The list itself is the switch: email
# alerts fire only when the org has at least one enabled address AND the
# operator configured SMTP (BRAIMSEC_SMTP_*). Delivery happens on the same
# trigger as webhook alerts (new findings >= threshold, failed scans).
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Public status pages + incident log (built on uptime monitoring)
# ---------------------------------------------------------------------------

@app.get("/api/status-pages")
@limiter.limit("60/minute")
async def list_status_pages(request: Request):
    """List this org's public status pages (viewer+)."""
    require_org_scope(request)
    from status_page import list_pages  # noqa: E402
    db = get_db()
    try:
        return list_pages(db, request.state.org_id)
    finally:
        db.close()


@app.post("/api/status-pages")
@limiter.limit("10/minute")
async def create_status_page(request: Request):
    """Publish a status page under /status/<slug> (member+)."""
    require_role(request, "member")
    from status_page import create_page  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            row = create_page(db, request.state.org_id,
                              body.get("title", ""), body.get("slug", ""),
                              body.get("headline", "") or "",
                              bool(body.get("enabled", True)))
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "status_page.created",
                  detail={"page_id": row["id"], "slug": row["slug"]}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.patch("/api/status-pages/{page_id}")
@limiter.limit("30/minute")
async def update_status_page(request: Request, page_id: int):
    """Update a status page's title/slug/headline/enabled (member+)."""
    require_role(request, "member")
    from status_page import update_page  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        fields = {k: body[k] for k in
                  ("title", "slug", "headline", "enabled") if k in body}
        try:
            row = update_page(db, page_id, request.state.org_id, **fields)
        except KeyError:
            raise HTTPException(404, "page not found")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "status_page.updated",
                  detail={"page_id": page_id,
                          "fields": sorted(fields)}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.delete("/api/status-pages/{page_id}")
@limiter.limit("30/minute")
async def delete_status_page(request: Request, page_id: int):
    """Delete a status page (member+)."""
    require_role(request, "member")
    from status_page import delete_page  # noqa: E402
    db = get_db()
    try:
        try:
            delete_page(db, page_id, request.state.org_id)
        except KeyError:
            raise HTTPException(404, "page not found")
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "status_page.deleted",
                  detail={"page_id": page_id}, db=db)
        db.commit()
        return {"deleted": page_id}
    finally:
        db.close()


@app.get("/api/incidents")
@limiter.limit("60/minute")
async def list_incidents_api(request: Request, status: str = "",
                             target_id: str = ""):
    """List incidents: ?status=open|investigating|...&target_id=N (viewer+)."""
    require_org_scope(request)
    from status_page import list_incidents  # noqa: E402
    db = get_db()
    try:
        try:
            tid = int(target_id) if target_id else None
            return list_incidents(db, request.state.org_id,
                                  status=status or None, target_id=tid)
        except ValueError as e:
            raise HTTPException(400, str(e))
    finally:
        db.close()


@app.post("/api/incidents")
@limiter.limit("10/minute")
async def create_incident_api(request: Request):
    """Open an incident manually (member+)."""
    require_role(request, "member")
    from status_page import create_incident  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            tid = body.get("target_id")
            row = create_incident(
                db, request.state.org_id, body.get("title", ""),
                body.get("status", "investigating") or "investigating",
                body.get("impact", "minor") or "minor",
                int(tid) if tid is not None else None,
                bool(body.get("public_visible", True)),
                created_by=request.state.actor,
                initial_message=body.get("message", "") or "")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "incident.created",
                  detail={"incident_id": row["id"],
                          "title": row["title"]}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.get("/api/incidents/{incident_id}")
@limiter.limit("60/minute")
async def get_incident_api(request: Request, incident_id: int):
    """Get one incident with its update timeline (viewer+)."""
    require_org_scope(request)
    from status_page import get_incident  # noqa: E402
    db = get_db()
    try:
        inc = get_incident(db, incident_id, request.state.org_id)
        if inc is None:
            raise HTTPException(404, "incident not found")
        return inc
    finally:
        db.close()


@app.patch("/api/incidents/{incident_id}")
@limiter.limit("30/minute")
async def update_incident_api(request: Request, incident_id: int):
    """Update title/impact/status/public_visible (member+)."""
    require_role(request, "member")
    from status_page import update_incident  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        fields = {k: body[k] for k in
                  ("title", "impact", "status", "public_visible")
                  if k in body}
        try:
            row = update_incident(db, incident_id, request.state.org_id,
                                  actor=request.state.actor, **fields)
        except KeyError:
            raise HTTPException(404, "incident not found")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "incident.resolved" if fields.get("status") == "resolved"
                  else "incident.updated",
                  detail={"incident_id": incident_id,
                          "fields": sorted(fields)}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.post("/api/incidents/{incident_id}/updates")
@limiter.limit("30/minute")
async def add_incident_update_api(request: Request, incident_id: int):
    """Append a timeline update, optionally changing status (member+)."""
    require_role(request, "member")
    from status_page import add_update  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            row = add_update(db, incident_id, request.state.org_id,
                             body.get("message", "") or "",
                             body.get("status") or None,
                             created_by=request.state.actor)
        except KeyError:
            raise HTTPException(404, "incident not found")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "incident_update.added",
                  detail={"incident_id": incident_id}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.post("/api/incidents/{incident_id}/resolve")
@limiter.limit("30/minute")
async def resolve_incident_api(request: Request, incident_id: int):
    """Resolve an incident with an optional closing message (member+)."""
    require_role(request, "member")
    from status_page import resolve_incident  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            row = resolve_incident(db, incident_id, request.state.org_id,
                                   body.get("message", "") or "",
                                   created_by=request.state.actor)
        except KeyError:
            raise HTTPException(404, "incident not found")
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "incident.resolved",
                  detail={"incident_id": incident_id}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.delete("/api/incidents/{incident_id}")
@limiter.limit("30/minute")
async def delete_incident_api(request: Request, incident_id: int):
    """Delete an incident and its timeline (member+)."""
    require_role(request, "member")
    from status_page import delete_incident  # noqa: E402
    db = get_db()
    try:
        try:
            delete_incident(db, incident_id, request.state.org_id)
        except KeyError:
            raise HTTPException(404, "incident not found")
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "incident.removed",
                  detail={"incident_id": incident_id}, db=db)
        db.commit()
        return {"deleted": incident_id}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Scheduled maintenance windows
# ---------------------------------------------------------------------------

@app.get("/api/maintenance")
@limiter.limit("60/minute")
async def list_maintenance(request: Request, include_past: str = ""):
    """List maintenance windows, active/upcoming first (viewer+)."""
    require_org_scope(request)
    from maintenance import list_windows  # noqa: E402
    db = get_db()
    try:
        return list_windows(db, request.state.org_id,
                            include_past=bool(include_past))
    finally:
        db.close()


@app.post("/api/maintenance")
@limiter.limit("10/minute")
async def create_maintenance(request: Request):
    """Schedule a maintenance window (member+)."""
    require_role(request, "member")
    from maintenance import create_window  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            row = create_window(
                db, request.state.org_id, body.get("title", ""),
                body.get("starts_at", ""), body.get("ends_at", ""),
                body.get("description", "") or "",
                body.get("target_ids"),
                created_by=request.state.actor)
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "maintenance.created",
                  detail={"window_id": row["id"],
                          "title": row["title"]}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.get("/api/maintenance/{window_id}")
@limiter.limit("60/minute")
async def get_maintenance(request: Request, window_id: int):
    """Get one maintenance window (viewer+)."""
    require_org_scope(request)
    from maintenance import get_window  # noqa: E402
    db = get_db()
    try:
        w = get_window(db, window_id, request.state.org_id)
        if w is None:
            raise HTTPException(404, "window not found")
        return w
    finally:
        db.close()


@app.patch("/api/maintenance/{window_id}")
@limiter.limit("30/minute")
async def update_maintenance(request: Request, window_id: int):
    """Edit a scheduled (not yet started) window (member+)."""
    require_role(request, "member")
    from maintenance import update_window  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        fields = {k: body[k] for k in
                  ("title", "description", "starts_at", "ends_at",
                   "target_ids") if k in body}
        try:
            row = update_window(db, window_id, request.state.org_id,
                                **fields)
        except KeyError:
            raise HTTPException(404, "window not found")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "maintenance.updated",
                  detail={"window_id": window_id,
                          "fields": sorted(fields)}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.post("/api/maintenance/{window_id}/cancel")
@limiter.limit("30/minute")
async def cancel_maintenance(request: Request, window_id: int):
    """Cancel a scheduled/active window (member+)."""
    require_role(request, "member")
    from maintenance import cancel_window  # noqa: E402
    db = get_db()
    try:
        try:
            row = cancel_window(db, window_id, request.state.org_id)
        except KeyError:
            raise HTTPException(404, "window not found")
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "maintenance.cancelled",
                  detail={"window_id": window_id}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.delete("/api/maintenance/{window_id}")
@limiter.limit("30/minute")
async def delete_maintenance(request: Request, window_id: int):
    """Delete a maintenance window (member+)."""
    require_role(request, "member")
    from maintenance import delete_window  # noqa: E402
    db = get_db()
    try:
        try:
            delete_window(db, window_id, request.state.org_id)
        except KeyError:
            raise HTTPException(404, "window not found")
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "maintenance.deleted",
                  detail={"window_id": window_id}, db=db)
        db.commit()
        return {"deleted": window_id}
    finally:
        db.close()


# ---------------------------------------------------------------------------
# Uptime digest (scheduled email summary)
# ---------------------------------------------------------------------------

@app.get("/api/uptime-digest/config")
@limiter.limit("60/minute")
async def get_digest_config(request: Request):
    """Get this org's digest configuration (viewer+)."""
    require_org_scope(request)
    from uptime_digest import get_config  # noqa: E402
    db = get_db()
    try:
        cfg = get_config(db, request.state.org_id)
        return cfg or {"org_id": request.state.org_id, "enabled": 0,
                       "frequency": "weekly", "day_of_week": 0,
                       "day_of_month": 1, "hour": 8,
                       "last_sent_at": None}
    finally:
        db.close()


@app.put("/api/uptime-digest/config")
@limiter.limit("10/minute")
async def put_digest_config(request: Request):
    """Create/update the digest schedule (member+)."""
    require_role(request, "member")
    from uptime_digest import upsert_config  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            row = upsert_config(
                db, request.state.org_id,
                bool(body.get("enabled", True)),
                body.get("frequency", "weekly") or "weekly",
                body.get("day_of_week", 0), body.get("day_of_month", 1),
                body.get("hour", 8))
        except ValueError as e:
            raise HTTPException(400, str(e))
        from audit import log_event  # noqa: E402
        log_event(request.state.org_id, request.state.actor,
                  "uptime_digest.configured",
                  detail={"frequency": row["frequency"],
                          "enabled": row["enabled"]}, db=db)
        db.commit()
        return row
    finally:
        db.close()


@app.get("/api/uptime-digest/preview")
@limiter.limit("30/minute")
async def preview_digest(request: Request, days: str = "7"):
    """Preview the digest JSON without sending (viewer+)."""
    require_org_scope(request)
    from uptime_digest import build_digest  # noqa: E402
    db = get_db()
    try:
        try:
            return build_digest(db, request.state.org_id, int(days))
        except ValueError as e:
            raise HTTPException(400, str(e))
    finally:
        db.close()


@app.post("/api/uptime-digest/send")
@limiter.limit("10/minute")
async def send_digest_now(request: Request):
    """Build and email the digest right now (member+)."""
    require_role(request, "member")
    from uptime_digest import send_digest  # noqa: E402
    body = await request.json()
    db = get_db()
    try:
        try:
            days = int(body.get("days", 7))
            return send_digest(db, request.state.org_id, days,
                               actor=request.state.actor)
        except ValueError as e:
            raise HTTPException(400, str(e))
    finally:
        db.close()


# Public (unauthenticated, read-only) status page ---------------------------
@app.get("/api/status/{slug}")
@limiter.limit("30/minute")
async def public_status_json(request: Request, slug: str):
    """Public JSON summary of an enabled status page (no auth)."""
    from status_page import public_summary  # noqa: E402
    db = get_db()
    try:
        data = public_summary(db, slug)
        if data is None:
            raise HTTPException(404, "status page not found")
        return data
    finally:
        db.close()


@app.get("/status/{slug}", response_class=HTMLResponse)
@limiter.limit("600/minute")
async def public_status_html(request: Request, slug: str):
    """Public human-readable status page (no auth), Arabic RTL."""
    from status_page import public_summary  # noqa: E402
    db = get_db()
    try:
        data = public_summary(db, slug)
    finally:
        db.close()
    if data is None:
        raise HTTPException(404, "status page not found")
    return _render_status_html(data)


def _render_status_html(data: dict) -> str:
    import html as _html  # noqa: E402
    esc = _html.escape
    overall = {"operational": ("🟢", "كل الأنظمة تعمل", "#16a34a"),
               "degraded": ("🟡", "تدهور جزئي", "#d97706"),
               "outage": ("🔴", "انقطاع", "#dc2626")}[data["overall"]]
    parts = [f"""<!doctype html><html dir="rtl" lang="ar"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{esc(data['title'])} — حالة الخدمة</title>
<style>body{{font-family:system-ui,'Segoe UI',Tahoma,sans-serif;background:#0f172a;
color:#e2e8f0;margin:0;padding:2rem 1rem}}main{{max-width:820px;margin:auto}}
.card{{background:#1e293b;border-radius:14px;padding:1.2rem 1.4rem;margin:1rem 0}}
.banner{{display:flex;align-items:center;gap:0.8rem;font-size:1.3rem;font-weight:700}}
.bars{{display:flex;gap:2px;align-items:flex-end;height:34px;margin-top:0.5rem}}
.bar{{flex:1;border-radius:3px;min-width:3px}}
h1{{margin:0 0 0.3rem}}p.mut{{opacity:0.7;font-size:0.9rem}}
.inc{{border-right:4px solid #d97706;padding-right:0.8rem;margin:0.8rem 0}}
.inc.resolved{{border-color:#16a34a}}
.tl{{font-size:0.85rem;opacity:0.85;margin:0.3rem 0}}
a{{color:#7dd3fc}}</style></head><body><main>
<h1>{esc(data['title'])}</h1>
<p class="mut">{esc(data['headline'] or '')}</p>
<div class="card"><div class="banner"><span>{overall[0]}</span>
<span style="color:{overall[2]}">{overall[1]}</span></div></div>"""]
    maint = data.get("maintenance") or []
    if maint:
        parts.append('<div class="card"><h3>🛠️ صيانة مجدولة</h3>')
        for m in maint:
            badge = ("🟡 جارية الآن" if m["status"] == "active"
                     else "📅 قادمة")
            parts.append(
                f'<div class="inc"><b>{esc(m["title"])}</b> '
                f'<span class="mut">{badge} · من '
                f'{esc(m["starts_at"][:16].replace("T", " "))} إلى '
                f'{esc(m["ends_at"][:16].replace("T", " "))}</span>')
            if m["description"]:
                parts.append(f'<div class="tl">{esc(m["description"])}</div>')
            parts.append("</div>")
        parts.append("</div>")
    for t in data["targets"]:
        st = {"up": "🟢 يعمل", "down": "🔴 متوقف", "error": "⚠️ خطأ فحص",
              "never": "⏳ لم يُفحص بعد"}.get(t["last_status"], t["last_status"])
        bars = []
        for h in t["history"]:
            u = h["uptime"]
            color = "#334155" if u is None else (
                "#16a34a" if u >= 0.99 else "#d97706" if u >= 0.9 else "#dc2626")
            bars.append(f'<div class="bar" title="{h["day"]}: '
                        f'{"" if u is None else round(u * 100, 1)}%"'
                        f' style="background:{color};'
                        f'height:{12 if u is None else 12 + int(u * 22)}px">'
                        f"</div>")
        up90 = ("لا بيانات" if t["uptime_90d"] is None
                else f"{round(t['uptime_90d'] * 100, 2)}%")
        parts.append(f"""<div class="card"><b>{esc(t['hostname'])}</b>
<span class="mut" dir="ltr">{esc(t['url'])}</span> — {st}
<span class="mut">· جهوزية 90 يوم: {up90}</span>
<div class="bars">{''.join(bars)}</div></div>""")
    active = [i for i in data["incidents"] if i["status"] != "resolved"]
    past = [i for i in data["incidents"] if i["status"] == "resolved"]
    certs = data.get("certificates") or []
    if certs:
        parts.append('<div class="card"><h3>🔒 شهادات TLS</h3>')
        for c in certs:
            st = c["last_status"]
            dl = c["last_days_left"]
            if st == "ok":
                badge = f"🟢 سارية ({dl} يوم متبقٍ)"
            elif st == "expiring" and dl is not None and dl <= 0:
                badge = "🔴 منتهية"
            elif st == "expiring":
                badge = f"🟡 تنتهي خلال {dl} يوم"
            elif st == "error":
                badge = "⚠️ تعذّر الفحص"
            else:
                badge = "⏳ لم تُفحص بعد"
            exp = (f' · تنتهي {esc(c["last_expires_at"][:10])}'
                   if c.get("last_expires_at") else "")
            parts.append(f'<div class="tl">🔒 <b dir="ltr">{esc(c["hostname"])}'
                         f'</b> — {badge}{exp}</div>')
        parts.append("</div>")
    if active:
        parts.append('<div class="card"><h3>🚨 حوادث جارية</h3>')
        for i in active:
            parts.append(_incident_html(i, esc, resolved=False))
        parts.append("</div>")
    if past:
        parts.append('<div class="card"><h3>📜 الحوادث السابقة</h3>')
        for i in past:
            parts.append(_incident_html(i, esc, resolved=True))
        parts.append("</div>")
    parts.append(f"""<p class="mut" style="text-align:center">
مدعوم بـ BraimSec · آخر تحديث {esc(data['generated_at'])}</p>
</main></body></html>""")
    return "".join(parts)


def _incident_html(inc: dict, esc, resolved: bool) -> str:
    from status_page import STATUS_AR, IMPACT_AR  # noqa: E402
    cls = "inc resolved" if resolved else "inc"
    out = [f'<div class="{cls}"><b>{esc(inc["title"])}</b> '
           f'<span class="mut">{STATUS_AR.get(inc["status"], inc["status"])}'
           f' · {IMPACT_AR.get(inc["impact"], inc["impact"])}'
           f' · بدأ {esc(inc["started_at"][:16])}']
    if resolved and inc.get("resolved_at"):
        out.append(f' · انتهى {esc(inc["resolved_at"][:16])}')
    out.append("</span>")
    for u in inc["updates"]:
        if u["message"]:
            out.append(f'<div class="tl">🕒 {esc(u["created_at"][:16])} — '
                       f'{esc(u["message"])}</div>')
    out.append("</div>")
    return "".join(out)

@app.get("/api/alert-emails")
@limiter.limit("60/minute")
def list_alert_emails(request: Request):
    """List the org's email alert recipients (viewer+, org scope).

    Also reports whether the server has SMTP configured — without it,
    alerts are recorded as ``skipped`` and never sent.
    """
    from email_alerts import get_org_emails, smtp_configured  # noqa: E402
    require_org_scope(request)
    return {"smtp_configured": smtp_configured(),
            "emails": get_org_emails(request.state.org_id)}


@app.post("/api/alert-emails")
@limiter.limit("30/minute")
async def add_alert_email(request: Request):
    """Add one recipient address (member+, org scope)."""
    from email_alerts import validate_email  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    try:
        email = validate_email(body.get("email") or "")
    except ValueError as e:
        raise HTTPException(400, str(e))
    db = get_db()
    dup = db.execute("SELECT id FROM alert_emails WHERE org_id=? AND email=?",
                     (request.state.org_id, email)).fetchone()
    if dup:
        db.close()
        raise HTTPException(409, "Address already registered")
    cur = db.execute(
        "INSERT INTO alert_emails (org_id, email, enabled, created_at)"
        " VALUES (?,?,1,?)",
        (request.state.org_id, email, now()))
    row = db.execute("SELECT id, email, enabled, created_at FROM alert_emails"
                     " WHERE rowid=?", (cur.lastrowid,)).fetchone()
    db.commit()
    db.close()
    _audit(request, "alert_email.added", "alert_email", row["id"],
           {"email": email})
    return dict(row)


@app.patch("/api/alert-emails/{email_id}")
@limiter.limit("30/minute")
async def toggle_alert_email(request: Request, email_id: int):
    """Enable/disable one recipient (member+, org scope)."""
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    if "enabled" not in body:
        raise HTTPException(400, "enabled: required (true|false)")
    db = get_db()
    row = db.execute("SELECT id FROM alert_emails WHERE id=? AND org_id=?",
                     (email_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Address not found")
    enabled = 1 if body["enabled"] else 0
    db.execute("UPDATE alert_emails SET enabled=? WHERE id=?",
               (enabled, email_id))
    db.commit()
    db.close()
    _audit(request, "alert_email.toggled", "alert_email", email_id,
           {"enabled": bool(enabled)})
    return {"id": email_id, "enabled": bool(enabled)}


@app.delete("/api/alert-emails/{email_id}")
@limiter.limit("30/minute")
def delete_alert_email(request: Request, email_id: int):
    """Remove one recipient address (member+, org scope)."""
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute(
        "SELECT email FROM alert_emails WHERE id=? AND org_id=?",
        (email_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Address not found")
    db.execute("DELETE FROM alert_emails WHERE id=?", (email_id,))
    db.commit()
    db.close()
    _audit(request, "alert_email.removed", "alert_email", email_id,
           {"email": row["email"]})
    return {"id": email_id, "deleted": True}


# ---------------------------------------------------------------------------
# Telegram alert chats (per-org). The list itself is the switch: telegram
# alerts fire only when the org registered at least one chat id AND the
# operator configured a bot (BRAIMSEC_TELEGRAM_BOT_TOKEN). Delivery happens
# on the same trigger as webhook/email alerts (new findings >= threshold,
# failed scans). Setup steps are documented in api/telegram_alerts.py.
# ---------------------------------------------------------------------------

@app.get("/api/telegram-chats")
@limiter.limit("60/minute")
def list_telegram_chats(request: Request):
    """List the org's telegram alert chats (viewer+, org scope).

    Also reports whether the server has a bot token configured — without
    it, alerts are recorded as ``skipped`` and never sent.
    """
    from telegram_alerts import get_org_chats, telegram_configured  # noqa: E402
    require_org_scope(request)
    return {"telegram_configured": telegram_configured(),
            "chats": get_org_chats(request.state.org_id)}


@app.post("/api/telegram-chats")
@limiter.limit("30/minute")
async def add_telegram_chat(request: Request):
    """Register one chat id (member+, org scope).

    Body: {"chat_id": "<telegram chat id>", "label": "optional"}.
    """
    from telegram_alerts import validate_chat_id  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    try:
        chat_id = validate_chat_id(body.get("chat_id"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    label = str(body.get("label") or "")[:80]
    label = " ".join(label.split())
    db = get_db()
    dup = db.execute("SELECT id FROM telegram_chats WHERE org_id=? AND chat_id=?",
                     (request.state.org_id, chat_id)).fetchone()
    if dup:
        db.close()
        raise HTTPException(409, "Chat already registered")
    cur = db.execute(
        "INSERT INTO telegram_chats (org_id, chat_id, label, created_at)"
        " VALUES (?,?,?,?)",
        (request.state.org_id, chat_id, label, now()))
    row = db.execute("SELECT id, chat_id, label, created_at FROM telegram_chats"
                     " WHERE rowid=?", (cur.lastrowid,)).fetchone()
    db.commit()
    db.close()
    _audit(request, "telegram_chat.added", "telegram_chat", row["id"],
           {"chat_id": chat_id, "label": label})
    return dict(row)


@app.delete("/api/telegram-chats/{chat_row_id}")
@limiter.limit("30/minute")
def delete_telegram_chat(request: Request, chat_row_id: int):
    """Remove one registered chat (member+, org scope)."""
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute(
        "SELECT chat_id FROM telegram_chats WHERE id=? AND org_id=?",
        (chat_row_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Chat not found")
    db.execute("DELETE FROM telegram_chats WHERE id=?", (chat_row_id,))
    db.commit()
    db.close()
    _audit(request, "telegram_chat.removed", "telegram_chat", chat_row_id,
           {"chat_id": row["chat_id"]})
    return {"id": chat_row_id, "deleted": True}


@app.get("/api/slack-webhooks")
@limiter.limit("60/minute")
def list_slack_webhooks(request: Request):
    """List the org's Slack alert webhooks (viewer+, org scope).

    Webhook URLs are never returned — only a masked tail. The secret lives
    encrypted in the DB.
    """
    from slack_alerts import get_org_webhooks  # noqa: E402
    require_org_scope(request)
    return {"webhooks": get_org_webhooks(request.state.org_id)}


@app.post("/api/slack-webhooks")
@limiter.limit("30/minute")
async def add_slack_webhook(request: Request):
    """Register one Slack incoming-webhook URL (member+, org scope).

    Body: {"webhook_url": "https://hooks.slack.com/services/...",
           "label": "optional, e.g. #security"}.
    The URL is Fernet-encrypted at rest and never returned by the API.
    """
    import hashlib  # noqa: E402
    require_plan_feature(request, "webhooks", "Webhook alerts")
    from slack_alerts import (get_org_webhooks, validate_webhook_url,  # noqa: E402
                              _encrypt)
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    try:
        url = validate_webhook_url(body.get("webhook_url"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    label = str(body.get("label") or "")[:80]
    label = " ".join(label.split())
    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    db = get_db()
    dup = db.execute(
        "SELECT id FROM slack_webhooks WHERE org_id=? AND url_hash=?",
        (request.state.org_id, url_hash)).fetchone()
    if dup:
        db.close()
        raise HTTPException(409, "Webhook already registered")
    cur = db.execute(
        "INSERT INTO slack_webhooks (org_id, webhook_url_enc, url_hash,"
        " label, created_at) VALUES (?,?,?,?,?)",
        (request.state.org_id, _encrypt(url), url_hash, label, now()))
    row_id = cur.lastrowid
    db.commit()
    db.close()
    _audit(request, "slack_webhook.added", "slack_webhook", row_id,
           {"label": label})
    webhooks = get_org_webhooks(request.state.org_id)
    return next(w for w in webhooks if w["id"] == row_id)


@app.delete("/api/slack-webhooks/{webhook_row_id}")
@limiter.limit("30/minute")
def delete_slack_webhook(request: Request, webhook_row_id: int):
    """Remove one registered Slack webhook (member+, org scope)."""
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute(
        "SELECT label FROM slack_webhooks WHERE id=? AND org_id=?",
        (webhook_row_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Webhook not found")
    db.execute("DELETE FROM slack_webhooks WHERE id=?", (webhook_row_id,))
    db.commit()
    db.close()
    _audit(request, "slack_webhook.removed", "slack_webhook", webhook_row_id,
           {"label": row["label"]})
    return {"id": webhook_row_id, "deleted": True}


@app.get("/api/teams-webhooks")
@limiter.limit("60/minute")
def list_teams_webhooks(request: Request):
    """List the org's Microsoft Teams alert webhooks (viewer+, org scope).

    Webhook URLs are never returned — only a masked form. The secret lives
    encrypted in the DB.
    """
    from teams_alerts import get_org_webhooks  # noqa: E402
    require_org_scope(request)
    return {"webhooks": get_org_webhooks(request.state.org_id)}


@app.post("/api/teams-webhooks")
@limiter.limit("30/minute")
async def add_teams_webhook(request: Request):
    """Register one Teams incoming-webhook URL (member+, org scope).

    Body: {"webhook_url": "https://…office.com/webhook/… or "
           "https://…logic.azure.com/…", "label": "optional"}.
    The URL is Fernet-encrypted at rest and never returned by the API.
    """
    import hashlib  # noqa: E402
    require_plan_feature(request, "webhooks", "Webhook alerts")
    from teams_alerts import (get_org_webhooks, validate_webhook_url,  # noqa: E402
                              _encrypt)
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    try:
        url = validate_webhook_url(body.get("webhook_url"))
    except ValueError as e:
        raise HTTPException(400, str(e))
    label = str(body.get("label") or "")[:80]
    label = " ".join(label.split())
    url_hash = hashlib.sha256(url.encode("utf-8")).hexdigest()
    db = get_db()
    dup = db.execute(
        "SELECT id FROM teams_webhooks WHERE org_id=? AND url_hash=?",
        (request.state.org_id, url_hash)).fetchone()
    if dup:
        db.close()
        raise HTTPException(409, "Webhook already registered")
    cur = db.execute(
        "INSERT INTO teams_webhooks (org_id, webhook_url_enc, url_hash,"
        " label, created_at) VALUES (?,?,?,?,?)",
        (request.state.org_id, _encrypt(url), url_hash, label, now()))
    row_id = cur.lastrowid
    db.commit()
    db.close()
    _audit(request, "teams_webhook.added", "teams_webhook", row_id,
           {"label": label})
    webhooks = get_org_webhooks(request.state.org_id)
    return next(w for w in webhooks if w["id"] == row_id)


@app.delete("/api/teams-webhooks/{webhook_row_id}")
@limiter.limit("30/minute")
def delete_teams_webhook(request: Request, webhook_row_id: int):
    """Remove one registered Teams webhook (member+, org scope)."""
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute(
        "SELECT label FROM teams_webhooks WHERE id=? AND org_id=?",
        (webhook_row_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Webhook not found")
    db.execute("DELETE FROM teams_webhooks WHERE id=?", (webhook_row_id,))
    db.commit()
    db.close()
    _audit(request, "teams_webhook.removed", "teams_webhook", webhook_row_id,
           {"label": row["label"]})
    return {"id": webhook_row_id, "deleted": True}


@app.get("/api/webhook-signing")
@limiter.limit("60/minute")
def get_webhook_signing(request: Request):
    """Show the org's outgoing-webhook signing status (viewer+, org scope).

    The secret itself is never returned — it is shown exactly once at
    rotation time. When configured, every scheduled/VCS alert webhook
    POST carries ``X-BraimSec-Signature: t=<ts>,v1=<hex>`` (HMAC-SHA256
    over ``"<ts>.<raw_body>"``) plus ``X-BraimSec-Timestamp``, so
    receivers can verify authenticity and reject replays older than
    5 minutes.
    """
    require_org_scope(request)
    db = get_db()
    row = db.execute(
        "SELECT created_at FROM webhook_signing_secrets WHERE org_id=?",
        (request.state.org_id,)).fetchone()
    db.close()
    return {"configured": bool(row),
            "created_at": row["created_at"] if row else None,
            "scheme": "HMAC-SHA256",
            "signature_header": "X-BraimSec-Signature",
            "timestamp_header": "X-BraimSec-Timestamp",
            "replay_tolerance_seconds": 300}


@app.post("/api/webhook-signing/rotate")
@limiter.limit("10/minute")
def rotate_webhook_signing(request: Request):
    """Generate a new signing secret for the org (member+, org scope).

    Returns ``{"signing_secret": "whsec_…"}`` — the ONLY time the secret
    is ever exposed. Store it where the webhook receiver can read it;
    the previous secret stops working immediately.
    """
    require_plan_feature(request, "webhooks", "Webhook alerts")
    from webhook_signing import rotate_org_signing_secret  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    secret = rotate_org_signing_secret(db, request.state.org_id)
    db.close()
    _audit(request, "webhook_signing.rotated", "webhook_signing",
           request.state.org_id, {})
    return {"signing_secret": secret,
            "warning": "Shown once — it will never be displayed again."}


def _fix_payload(row):
    """Serialize the cached AI fix-suggestion columns of a finding row."""
    try:
        checks = json.loads(row.get("fix_checks") or "{}")
    except Exception:  # noqa: BLE001 - corrupted cache entry: treat as empty
        checks = {}
    return {
        "explanation": mask_secrets(row.get("fix_explanation")),
        "diff": mask_secrets(row.get("fix_diff")),
        "confidence": row.get("fix_confidence"),
        "caveats": mask_secrets(row.get("fix_caveats")),
        "checks": checks,  # {applies, syntax_ok}: mechanical sanity only
        "generated_at": row.get("fix_generated_at"),
    }


@app.get("/api/upload-limits")
def upload_limits(request: Request):
    """Declared ZIP limits (viewer+); same values the server enforces."""
    require_role(request, "viewer")
    return upload_limits_payload()


@app.get("/api/ai/status")
def ai_status(request: Request):
    """AI fix-provider status (viewer+), without any secret material."""
    require_role(request, "viewer")
    return ai_status_payload()


@app.post("/api/findings/{finding_id}/fix-suggestion")
@limiter.limit("30/minute")  # LLM calls are expensive — stricter budget
def fix_suggestion(request: Request, finding_id: int):
    """AI-powered fix suggestion for one finding.

    On demand and cached: the first call spends **two** units of the monthly
    ``ai_review`` quota (proposal §4.3: patch generation is billed at ×2
    weight) and stores the suggestion on the finding; later calls return the
    cached suggestion for free.
    """
    require_role(request, "member")  # generation costs 2 AI units
    org_id = request.state.org_id
    db = get_db()
    pred, params = _scan_scope(request, "s")
    row = db.execute(
        f"""SELECT f.* FROM findings f JOIN scans s ON s.id = f.scan_id
           WHERE f.id = ? AND {pred}""",
        (finding_id, *params)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Finding not found")
    finding = dict(row)
    if finding.get("fix_generated_at"):
        db.close()
        return {"finding_id": finding_id, "cached": True,
                "suggestion": _fix_payload(finding)}
    # One fix = one LLM call = two ai_review units (×2 weight, proposal §4.3).
    allowed, used, quota = quota_check(org_id, "ai_review", 2)
    if not allowed:
        db.close()
        raise HTTPException(
            402,
            f"Monthly AI-review quota exceeded ({used}/{quota} used; "
            "fix generation costs 2 units). Upgrade your plan to continue.",
        )
    client = make_llm_client()
    if not client.configured:
        db.close()
        raise HTTPException(
            503,
            "مزود الذكاء الاصطناعي غير مُعد على هذا السيرفر — "
            "فعّل AI_API_URL وAI_API_KEY وAI_MODEL وقت النشر "
            "(أو BRAIMSEC_GROQ_API_KEY) لاستخدام اقتراحات الإصلاح.",
        )
    func_src, imports_src = extract_fix_context(
        finding.get("file") or "", finding.get("line") or 0)
    t0 = time.monotonic()
    try:
        gen = generate_fix(client, finding, func_src, imports_src)
    except Exception as e:  # noqa: BLE001 - LLM failure: clean error
        db.close()
        raise HTTPException(502, f"Fix generation failed: {e}")
    wall_ms = int((time.monotonic() - t0) * 1000)
    checks = validate_fix(finding.get("file") or "",
                          gen["fix_original"], gen["fix_patched"])
    # Backend hygiene on the stored prose (anchoring above used the raw
    # model output). The dashboard HTML-escapes on render; this is the
    # defense-in-depth half.
    gen["fix_explanation"] = sanitize_text(gen.get("fix_explanation", ""),
                                           2000)
    gen["fix_caveats"] = sanitize_text(gen.get("fix_caveats", ""), 2000)
    # Never store a full secret value quoted by the model (anchoring
    # above already used the raw output; masking is storage-only).
    gen["fix_explanation"] = mask_secrets(gen["fix_explanation"])
    gen["fix_caveats"] = mask_secrets(gen["fix_caveats"])
    checks["diff"] = mask_secrets(checks.get("diff"))
    generated_at = now()
    db.execute(
        """UPDATE findings SET fix_diff=?, fix_explanation=?, fix_confidence=?,
           fix_caveats=?, fix_checks=?, fix_generated_at=? WHERE id=?""",
        (checks["diff"], gen["fix_explanation"], gen["fix_confidence"],
         gen["fix_caveats"], json.dumps(checks), generated_at, finding_id))
    db.commit()
    db.close()
    # ×2 billing weight for patch generation: two ledger rows.
    record_usage(org_id, "ai_review", finding["scan_id"], wall_time_ms=wall_ms)
    record_usage(org_id, "ai_review", finding["scan_id"])
    db2 = get_db()
    row2 = db2.execute(
        "SELECT * FROM findings WHERE id=?", (finding_id,)).fetchone()
    payload = _fix_payload(dict(row2))
    db2.close()
    _audit(request, "fix_suggestion.requested", "finding", finding_id,
           {"scan_id": finding["scan_id"]})
    return {"finding_id": finding_id, "cached": False, "suggestion": payload}


@app.post("/api/findings/{finding_id}/patch-verify")
@limiter.limit("30/minute")  # deterministic re-scan (~2 semgrep runs)
def patch_verify_endpoint(request: Request, finding_id: int):
    """Closed-loop verification of a stored fix suggestion (Proposal Part 1).

    Runs the stored patch through eligibility -> fuzzy apply -> semgrep
    re-scan and stores the verdict on the finding
    (``fix_checks["verification"]``). Deterministic: no LLM, no quota
    consumed. A ``verified`` patch is still framed as a suggestion
    requiring human review — never a guaranteed fix.
    """
    require_role(request, "member")
    org_id = request.state.org_id
    db = get_db()
    pred, params = _scan_scope(request, "s")
    row = db.execute(
        f"""SELECT f.*, s.target_dir FROM findings f
           JOIN scans s ON s.id = f.scan_id
           WHERE f.id = ? AND {pred}""",
        (finding_id, *params)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Finding not found")
    finding = dict(row)
    target_dir = finding.pop("target_dir", None)
    diff = finding.get("fix_diff")
    if not diff:
        db.close()
        raise HTTPException(
            400, "No fix suggestion stored for this finding — call "
                 "POST /api/findings/{id}/fix-suggestion first")
    if not target_dir or not os.path.isdir(target_dir):
        db.close()
        raise HTTPException(
            409, "Scan sources are no longer available "
                 "(deleted after scan — zero-retention); verification "
                 "needs the original file")
    verdict = verify_patch(
        {"id": finding_id, "tool": finding.get("tool"),
         "rule_id": finding.get("rule_id"), "file": finding.get("file"),
         "line": finding.get("line")},
        target_dir, diff, run_tests=True)
    try:
        checks = json.loads(finding.get("fix_checks") or "{}")
    except Exception:  # noqa: BLE001 - corrupted cache entry: treat as empty
        checks = {}
    checks["verification"] = verdict
    db.execute("UPDATE findings SET fix_checks=? WHERE id=?",
               (json.dumps(checks), finding_id))
    db.commit()
    db.close()
    _audit(request, "patch_verify.requested", "finding", finding_id,
           {"verdict": verdict.get("verified") if isinstance(verdict, dict) else None})
    return {"finding_id": finding_id, "verification": verdict}


@app.get("/api/findings/{finding_id}/taint-flow")
@limiter.limit("30/minute")  # on-demand semgrep/AST work per call
def taint_flow(request: Request, finding_id: int):
    """Linear taint-flow trace for one finding (Proposal Part 3, v1).

    Deterministic — no LLM, no quota consumed. Returns the proposal §2
    schema: ordered steps (source -> propagation -> sink) each labeled with
    ``origin`` (``semgrep-trace`` | ``ast-slice``; ``ai-inferred`` is
    reserved for the AI layer and never emitted here), plus the tri-state
    ``sanitization`` verdict (unsanitized / sanitized / uncertain).
    """
    org_id = request.state.org_id
    db = get_db()
    pred, params = _scan_scope(request, "s")
    row = db.execute(
        f"""SELECT f.*, s.target_dir FROM findings f
           JOIN scans s ON s.id = f.scan_id
           WHERE f.id = ? AND {pred}""",
        (finding_id, *params)).fetchone()
    db.close()
    if not row:
        raise HTTPException(404, "Finding not found")
    finding = dict(row)
    target_dir = finding.pop("target_dir", None)
    if not target_dir or not os.path.isdir(target_dir):
        # zero-retention: zip-scan sources are deleted after the scan
        return {"available": False, "finding_id": finding_id,
                "reason": ("Scan sources are no longer available "
                           "(deleted after scan — zero-retention).")}
    return extract_taint_path(finding, target_dir)


# ---------------------------------------------------------------------------
# Team finding triage: status workflow, assignment, change history.
# ---------------------------------------------------------------------------

TRIAGE_STATUSES = ("open", "in_progress", "false_positive", "fixed",
                   "accepted_risk")


def _triage_finding(db, request: Request, finding_id: int):
    """Fetch one finding visible to the caller (org/project scope).

    Returns the finding dict (with org_id) or None.
    """
    pred, params = _scan_scope(request, "s")
    row = db.execute(
        f"""SELECT f.*, s.org_id FROM findings f
            JOIN scans s ON s.id = f.scan_id
            WHERE f.id=? AND {pred}""",
        (finding_id, *params)).fetchone()
    return dict(row) if row else None


def _validate_assignee(db, org_id: str, assigned_to):
    """assigned_to must be a live API key of the caller's org (or empty)."""
    if assigned_to in (None, ""):
        return None
    row = db.execute(
        "SELECT id FROM api_keys WHERE id=? AND org_id=? AND revoked=0",
        (assigned_to, org_id)).fetchone()
    if not row:
        raise HTTPException(
            400, "assigned_to: unknown or revoked key in this org")
    return assigned_to


def _sync_suppression(db, org_id: str, finding: dict, old_status: str,
                      new_status: str, actor: str):
    """Keep finding_suppressions in step with the triage status.

    Marking false_positive suppresses the finding's fingerprint
    (tool|rule_id|file|message — same scheme as the scheduler) so it
    never re-alerts on later scheduled runs; leaving false_positive
    lifts the suppression again.
    """
    from scheduler import finding_fingerprint  # noqa: E402
    fp = finding_fingerprint(finding.get("tool") or "",
                             finding.get("rule_id") or "",
                             finding.get("file") or "",
                             finding.get("message") or "")
    now = datetime.now(timezone.utc).isoformat()
    if new_status == "false_positive" and old_status != "false_positive":
        db.execute(
            "INSERT OR IGNORE INTO finding_suppressions"
            " (org_id, fingerprint, reason, created_by, created_at)"
            " VALUES (?,?,?,?,?)",
            (org_id, fp, (finding.get("message") or "")[:200], actor, now))
    elif old_status == "false_positive" and new_status != "false_positive":
        db.execute(
            "DELETE FROM finding_suppressions WHERE org_id=? AND fingerprint=?",
            (org_id, fp))


def _apply_triage(db, request: Request, finding_id: int, finding: dict,
                  status, assigned_to, note, actor: str, org_id: str,
                  validate_assignee: bool):
    """Upsert triage row + history + suppression sync. Returns the new state."""
    cur = db.execute("SELECT * FROM finding_triage WHERE finding_id=?",
                     (finding_id,)).fetchone()
    cur = dict(cur) if cur else None
    old_status = (cur or {}).get("status", "open")
    new_status = status if status is not None else old_status
    if validate_assignee:
        new_assignee = _validate_assignee(db, org_id, assigned_to)
    else:
        new_assignee = (cur or {}).get("assigned_to")
    new_note = note if note is not None else (cur or {}).get("note", "")
    now = datetime.now(timezone.utc).isoformat()
    if cur:
        db.execute(
            "UPDATE finding_triage SET status=?, assigned_to=?, note=?,"
            " updated_by=?, updated_at=? WHERE finding_id=?",
            (new_status, new_assignee, new_note, actor, now, finding_id))
    else:
        db.execute(
            "INSERT INTO finding_triage (finding_id, status, assigned_to,"
            " note, updated_by, updated_at) VALUES (?,?,?,?,?,?)",
            (finding_id, new_status, new_assignee, new_note, actor, now))
    db.execute(
        "INSERT INTO triage_history (finding_id, org_id, changed_by,"
        " changed_at, from_status, to_status, note)"
        " VALUES (?,?,?,?,?,?,?)",
        (finding_id, org_id, actor, now, old_status, new_status,
         new_note or ""))
    _sync_suppression(db, org_id, finding, old_status, new_status, actor)
    return {"finding_id": finding_id, "status": new_status,
            "assigned_to": new_assignee, "note": new_note,
            "updated_by": actor, "updated_at": now}


@app.get("/api/team")
@limiter.limit("60/minute")
def list_team(request: Request):
    """Org members available for finding assignment (member+).

    Returns key id, name, prefix and role — never hashes. A project-scoped
    key sees only its own project's keys.
    """
    require_role(request, "member")
    key_pid = getattr(request.state, "project_id", None)
    db = get_db()
    try:
        if key_pid:
            rows = db.execute(
                "SELECT id, name, key_prefix, role FROM api_keys"
                " WHERE org_id=? AND project_id=? AND revoked=0 ORDER BY name",
                (request.state.org_id, key_pid)).fetchall()
        else:
            rows = db.execute(
                "SELECT id, name, key_prefix, role FROM api_keys"
                " WHERE org_id=? AND revoked=0 ORDER BY name",
                (request.state.org_id,)).fetchall()
        return [dict(r) for r in rows]
    finally:
        db.close()


def _team_http(e):
    """Map team.py domain errors to HTTP status codes."""
    if isinstance(e, teammod.TeamPermissionError):
        return HTTPException(403, str(e))
    if isinstance(e, teammod.TeamNotFoundError):
        return HTTPException(404, str(e) or "Not found")
    if isinstance(e, teammod.TeamConflictError):
        return HTTPException(409, str(e))
    return HTTPException(400, str(e))


async def _json_body(request: Request) -> dict:
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    return body


@app.get("/api/team/members")
@limiter.limit("60/minute")
def team_members(request: Request):
    """Human team members of the caller's org (viewer+, org scope)."""
    require_role(request, "viewer")
    require_org_scope(request)
    return {"members": teammod.list_members(request.state.org_id),
            "invites": teammod.list_invites(request.state.org_id)}


@app.post("/api/team/invites")
@limiter.limit("30/minute")
async def team_create_invite(request: Request):
    """Create a one-time team invite link (admin+; owner for admin role).

    No email is sent: the raw token is returned once and the inviter
    shares the link themselves. Body: {email, role}.
    """
    require_role(request, "admin")
    require_org_scope(request)
    body = await _json_body(request)
    actor = getattr(request.state, "user_id", None) or \
        getattr(request.state, "actor", "")
    try:
        invite = teammod.create_invite(
            request.state.org_id, str(body.get("email", "")),
            str(body.get("role", "member")), actor,
            actor_role=getattr(request.state, "role", "viewer"))
    except teammod.TeamError as e:
        raise _team_http(e)
    token = invite.pop("token")
    _audit(request, "team.invite_created", "team_invite", invite["id"],
           {"email": invite["email"], "role": invite["role"]})
    return {"invite": invite, "token": token,
            "invite_path": "/#invite=" + token,
            "note": "Share this link yourself — no email is sent. "
                    "It works once and expires in 7 days."}


@app.delete("/api/team/invites/{invite_id}")
@limiter.limit("30/minute")
def team_revoke_invite(request: Request, invite_id: str):
    """Revoke a pending team invite (admin+)."""
    require_role(request, "admin")
    require_org_scope(request)
    try:
        invite = teammod.revoke_invite(
            request.state.org_id, invite_id,
            actor_role=getattr(request.state, "role", "viewer"),
            actor_user_id=getattr(request.state, "user_id", None))
    except teammod.TeamError as e:
        raise _team_http(e)
    _audit(request, "team.invite_revoked", "team_invite", invite_id, {})
    return {"invite": invite}


@app.patch("/api/team/members/{user_id}")
@limiter.limit("30/minute")
async def team_update_member(request: Request, user_id: str):
    """Change a member's role (admin+; owner-only rules in team.py).

    Roles: viewer = view results, member = scan + triage,
    admin = team/keys, owner = billing + everything.
    """
    require_role(request, "admin")
    require_org_scope(request)
    body = await _json_body(request)
    try:
        member = teammod.update_member_role(
            request.state.org_id, user_id, str(body.get("role", "")),
            actor_role=getattr(request.state, "role", "viewer"),
            actor_user_id=getattr(request.state, "user_id", None))
    except teammod.TeamError as e:
        raise _team_http(e)
    _audit(request, "team.member_role_changed", "team_member", user_id,
           {"role": member["role"]})
    return {"member": member}


@app.delete("/api/team/members/{user_id}")
@limiter.limit("30/minute")
def team_remove_member(request: Request, user_id: str):
    """Remove a member and revoke their sessions (admin+)."""
    require_role(request, "admin")
    require_org_scope(request)
    try:
        removed = teammod.remove_member(
            request.state.org_id, user_id,
            actor_role=getattr(request.state, "role", "viewer"),
            actor_user_id=getattr(request.state, "user_id", None))
    except teammod.TeamError as e:
        raise _team_http(e)
    _audit(request, "team.member_removed", "team_member", user_id, {})
    return {"removed": removed}


@app.post("/api/team/invites/accept")
@limiter.limit("10/minute")
async def team_accept_invite(request: Request):
    """Accept a one-time invite link and create the member account.

    Public (the invitee has no credential yet); the single-use token
    is the credential. Body: {token, email, password}. Returns a
    session token shown once.
    """
    body = await _json_body(request)
    try:
        result = teammod.accept_invite(
            str(body.get("token", "")), str(body.get("email", "")),
            body.get("password", ""))
    except teammod.TeamError as e:
        raise _team_http(e)
    try:
        log_event(result["user"]["org_id"], result["user"]["email"],
                  "team.invite_accepted", "team_invite",
                  str(result.get("invite_id", "")),
                  {"role": result["user"].get("role", "")},
                  request.client.host if request.client else "")
    except Exception:  # noqa: BLE001 - account exists; audit best-effort here
        pass
    return {"user": result["user"],
            "session_token": result["session_token"],
            "token_note": "Save this session token now — it is shown "
                          "only once. Send it as the X-API-Key header."}


@app.get("/api/dependency-alerts")
@limiter.limit("60/minute")
def dependency_alerts(request: Request):
    """Dependency monitoring: snapshots + OSV alerts (viewer+).

    Pins captured at scan time are re-checked against OSV daily, so a
    vulnerability disclosed after the scan — with no code change —
    appears here. Project-scoped keys see only their project.
    """
    require_role(request, "viewer")
    pid = getattr(request.state, "project_id", None)
    return depmon.list_monitoring(request.state.org_id, pid)


@app.post("/api/dependency-alerts/{alert_id}/ack")
@limiter.limit("60/minute")
def dependency_alert_ack(request: Request, alert_id: int):
    """Acknowledge one dependency alert (member+). Idempotent."""
    require_role(request, "member")
    pid = getattr(request.state, "project_id", None)
    if pid:
        visible = depmon.list_monitoring(request.state.org_id, pid)
        if alert_id not in {a["id"] for a in visible["alerts"]}:
            raise HTTPException(404, "Dependency alert not found")
    alert = depmon.acknowledge_alert(request.state.org_id, alert_id)
    if not alert:
        raise HTTPException(404, "Dependency alert not found")
    _audit(request, "dependency.alert_acknowledged", "dependency_alert",
           alert_id, {"package": alert.get("name"),
                      "vuln_id": alert.get("vuln_id")})
    return {"alert": alert}


@app.get("/api/findings/{finding_id}/triage")
@limiter.limit("60/minute")
def get_triage(request: Request, finding_id: int):
    """Current triage state + change history of one finding (viewer+)."""
    db = get_db()
    finding = _triage_finding(db, request, finding_id)
    if not finding:
        db.close()
        raise HTTPException(404, "Finding not found")
    cur = db.execute("SELECT * FROM finding_triage WHERE finding_id=?",
                     (finding_id,)).fetchone()
    hist = db.execute(
        "SELECT changed_by, changed_at, from_status, to_status, note"
        " FROM triage_history WHERE finding_id=?"
        " ORDER BY changed_at DESC, id DESC",
        (finding_id,)).fetchall()
    db.close()
    return {
        "finding_id": finding_id,
        "triage": dict(cur) if cur else {"status": "open",
                                        "assigned_to": None, "note": ""},
        "history": [dict(h) for h in hist],
    }


@app.patch("/api/findings/{finding_id}/triage")
@limiter.limit("60/minute")
async def triage_finding(request: Request, finding_id: int):
    """Team triage of one finding (member+).

    Body: {"status": "open|in_progress|false_positive|fixed|accepted_risk",
           "assigned_to": "<api key id>" | null, "note": "..."}.
    Every change is recorded in triage_history; marking false_positive
    suppresses the fingerprint from future scheduled-scan alerts, and
    leaving false_positive lifts the suppression.
    """
    require_role(request, "member")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    body = body or {}
    status = body.get("status")
    if status is not None and status not in TRIAGE_STATUSES:
        raise HTTPException(400, f"status: one of {TRIAGE_STATUSES}")
    if status is None and "assigned_to" not in body and "note" not in body:
        raise HTTPException(
            400, "Nothing to update: provide status, assigned_to or note")
    db = get_db()
    finding = _triage_finding(db, request, finding_id)
    if not finding:
        db.close()
        raise HTTPException(404, "Finding not found")
    org_id = request.state.org_id
    actor = getattr(request.state, "actor", "")
    out = _apply_triage(db, request, finding_id, finding, status,
                        body.get("assigned_to"),
                        body.get("note") if "note" in body else None,
                        actor, org_id,
                        validate_assignee="assigned_to" in body)
    db.commit()
    db.close()
    _audit(request, "finding.triaged", "finding", finding_id,
           {"from": out["status"], "assigned_to": out["assigned_to"]})
    return out


@app.post("/api/findings/triage-bulk")
@limiter.limit("30/minute")
async def triage_bulk(request: Request):
    """Triage many findings at once (member+).

    Body: {"finding_ids": [1, 2, 3], "status": "...",
           "assigned_to": "<key id>" | null, "note": "..."}.
    Findings not visible to the caller are skipped and reported.
    """
    require_role(request, "member")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    body = body or {}
    ids = body.get("finding_ids") or []
    if not isinstance(ids, list) or not ids:
        raise HTTPException(400, "finding_ids: non-empty list required")
    if len(ids) > 200:
        raise HTTPException(400, "finding_ids: max 200 per call")
    status = body.get("status")
    if status is not None and status not in TRIAGE_STATUSES:
        raise HTTPException(400, f"status: one of {TRIAGE_STATUSES}")
    db = get_db()
    org_id = request.state.org_id
    actor = getattr(request.state, "actor", "")
    assignee = (_validate_assignee(db, org_id, body.get("assigned_to"))
                if "assigned_to" in body else None)
    note = body.get("note") if "note" in body else None
    change_assignee = "assigned_to" in body
    updated, skipped = [], []
    for raw in ids:
        try:
            fid = int(raw)
        except (TypeError, ValueError):
            skipped.append(raw)
            continue
        finding = _triage_finding(db, request, fid)
        if not finding:
            skipped.append(fid)
            continue
        _apply_triage(db, request, fid, finding, status, assignee, note,
                      actor, org_id, validate_assignee=change_assignee)
        updated.append(fid)
    db.commit()
    db.close()
    _audit(request, "finding.triaged_bulk", "finding", "",
           {"updated": len(updated), "skipped": len(skipped)})
    return {"updated": updated, "skipped": skipped}


@app.get("/api/scans/{scan_id}/sarif")
@limiter.limit("30/minute")
def scan_sarif(request: Request, scan_id: str):
    """SARIF 2.1.0 export of a scan's findings.

    Served as ``application/sarif+json`` with a Content-Disposition so it
    downloads as ``braimsec-<scan_id>.sarif``. Drop the file into GitHub
    code scanning via ``github/codeql-action/upload-sarif`` (see
    reports/SARIF.md) or any other SARIF 2.1.0 consumer.

    RBAC + per-org isolation are enforced by scan_results (404 for a
    missing scan or one belonging to another org). The document is a pure,
    deterministic function of the stored findings — no rescan, no LLM.
    """
    findings = scan_results(request, scan_id)
    doc = build_sarif(
        [{
            "tool": f["tool"], "rule_id": f["rule_id"],
            "severity": f["severity"], "message": f["message"],
            "file": f["file"], "line": f["line"] or 1, "col": f["col"] or 1,
        } for f in findings],
        scan_id=scan_id)
    try:
        validate_sarif(doc)
    except SarifError as e:
        raise HTTPException(500, f"sarif build refused: {e}")
    body = json.dumps(doc, ensure_ascii=False, sort_keys=True).encode("utf-8")
    return Response(
        content=body, media_type="application/sarif+json",
        headers={"Content-Disposition":
                 f'attachment; filename="braimsec-{scan_id}.sarif"'})


@app.get("/api/scans/{scan_id}/badge.svg")
@limiter.limit("60/minute")
def scan_badge(request: Request, scan_id: str):
    """Public shields.io-style status badge (SVG).

    Embed in a README: ``<img src="https://<host>/api/scans/<id>/badge.svg">``.
    No authentication — the badge exposes only *aggregate* severity counts
    (never file names, messages, targets or org data); scan ids are
    unguessable (12 hex chars). Unknown scan -> 404, not a badge.
    Deterministic: same scan state always yields the same SVG bytes.
    """
    db = get_db()
    row = db.execute("SELECT id, status FROM scans WHERE id=?",
                     (scan_id,)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Scan not found")
    counts = {}
    if row["status"] == "done":
        for r in db.execute(
                "SELECT severity, COUNT(*) c FROM findings WHERE scan_id=? "
                "GROUP BY severity", (scan_id,)):
            counts[r["severity"]] = r["c"]
    db.close()
    svg = build_badge_svg(row["status"], counts)
    return Response(
        content=svg.encode("utf-8"), media_type="image/svg+xml",
        headers={"Cache-Control": "no-store",
                 "X-Content-Type-Options": "nosniff"})


# ---------------------------------------------------------------------------
# Security-scan certificates (api/certificates.py)
#
# Issued automatically when a scan completes with no critical/high
# findings (hook in tasks._run_scan_impl), or manually by an admin for
# website/API scopes. Verification + the certificate page are public
# (QR code on every certificate); issuance/revocation are authed.
# ---------------------------------------------------------------------------

@app.get("/api/verify/{cert_number}")
@limiter.limit("30/minute")
def verify_certificate(request: Request, cert_number: str):
    """Public certificate verification by exact number (no auth).

    Exposes identity/scope/dates/engine/aggregate counts only. Unknown
    or malformed numbers get the same 404 — no enumeration oracle.
    """
    cert = certmod.get_certificate(cert_number)
    if cert is None:
        raise HTTPException(404, "Certificate not found")
    # Public data, fetched cross-origin by braimsec.world/verify.html.
    return JSONResponse(certmod.public_view(cert),
                        headers={"Access-Control-Allow-Origin": "*"})


@app.get("/verify/{cert_number}", response_class=HTMLResponse)
@limiter.limit("30/minute")
def verify_certificate_page(request: Request, cert_number: str):
    """Human-readable public verification page (QR landing)."""
    cert = certmod.get_certificate(cert_number)
    if cert is None:
        raise HTTPException(404, "Certificate not found")
    return HTMLResponse(certmod.render_certificate_html(cert))


@app.get("/certificate/{cert_number}", response_class=HTMLResponse)
@limiter.limit("30/minute")
def certificate_page(request: Request, cert_number: str):
    """The certificate document itself (public, shareable)."""
    cert = certmod.get_certificate(cert_number)
    if cert is None:
        raise HTTPException(404, "Certificate not found")
    return HTMLResponse(certmod.render_certificate_html(cert))


@app.get("/api/certificates")
@limiter.limit("60/minute")
def list_certificates_endpoint(request: Request):
    """Certificates issued to the caller's org (newest first)."""
    return [certmod.public_view(c)
            for c in certmod.list_certificates(request.state.org_id)]


@app.post("/api/scans/{scan_id}/certificate")
@limiter.limit("30/minute")
def issue_scan_certificate(request: Request, scan_id: str):
    """Issue (or fetch) the certificate for one of the org's scans.

    The automatic path already does this on scan completion; this is
    the explicit/backfill route. Refuses (422) when the scan is not
    done or has critical/high findings — never a certificate for a
    failed or dirty scan.
    """
    require_role(request, "member")
    db = get_db()
    pred, params = _scan_scope(request, "")
    row = db.execute(f"SELECT id FROM scans WHERE id=? AND {pred}",
                     (scan_id, *params)).fetchone()
    db.close()
    if not row:
        raise HTTPException(404, "Scan not found")
    try:
        cert = certmod.issue_for_scan(scan_id)
    except certmod.CertificateError as e:
        raise HTTPException(422, str(e))
    if cert is None:
        raise HTTPException(
            422, "Scan is not eligible for a certificate (not completed, "
                 "or critical/high findings present)")
    _audit(request, "certificate.issued", "certificate",
           cert["cert_number"], {"scan_id": scan_id})
    return certmod.public_view(cert)


@app.post("/api/certificates")
@limiter.limit("30/minute")
async def issue_manual_certificate(request: Request):
    """Manual certificate for a website/API scope (admin attestation).

    Body: {org_name, scope_type: website|api|source_code, scope_target,
    findings: {critical, high, medium, low}, owner_name?, validity_days?}
    The same no-critical/high rule applies to the attested counts.
    """
    require_role(request, "admin")
    require_org_scope(request)
    body = await request.json()
    scope_type = str(body.get("scope_type") or "")
    scope_target = str(body.get("scope_target") or "").strip()
    org_name = str(body.get("org_name") or "").strip()
    if scope_type not in certmod.SCOPES:
        raise HTTPException(400, f"scope_type: one of {certmod.SCOPES}")
    if not scope_target or not org_name:
        raise HTTPException(400, "org_name and scope_target are required")
    findings = body.get("findings") or {}
    if not isinstance(findings, dict):
        raise HTTPException(400, "findings must be an object of counts")
    try:
        counts = {str(k): int(v) for k, v in findings.items()}
    except (TypeError, ValueError):
        raise HTTPException(400, "findings counts must be integers")
    if any(v < 0 for v in counts.values()):
        raise HTTPException(400, "findings counts must be >= 0")
    validity = body.get("validity_days") or certmod.DEFAULT_VALIDITY_DAYS
    try:
        validity = int(validity)
    except (TypeError, ValueError):
        raise HTTPException(400, "validity_days must be an integer")
    if not 1 <= validity <= 365:
        raise HTTPException(400, "validity_days must be between 1 and 365")
    try:
        cert = certmod.issue_manual(
            org_id=request.state.org_id, org_name=org_name,
            scope_type=scope_type, scope_target=scope_target,
            counts=counts,
            owner_name=str(body.get("owner_name") or "") or None,
            validity_days=validity)
    except certmod.CertificateError as e:
        raise HTTPException(422, str(e))
    _audit(request, "certificate.issued", "certificate",
           cert["cert_number"],
           {"scope_type": scope_type, "scope_target": scope_target,
            "manual": True})
    return certmod.public_view(cert)


@app.post("/api/certificates/{cert_number}/revoke")
@limiter.limit("30/minute")
def revoke_certificate_endpoint(request: Request, cert_number: str):
    """Revoke a certificate (admin of the owning org, or platform owner)."""
    require_role(request, "admin")
    require_org_scope(request)
    cert = certmod.get_certificate(cert_number)
    if cert is None or (cert["org_id"] != request.state.org_id
                        and request.state.org_id != OWNER_ORG_ID):
        raise HTTPException(404, "Certificate not found")
    revoked = certmod.revoke_certificate(cert_number)
    _audit(request, "certificate.revoked", "certificate", cert_number, {})
    return certmod.public_view(revoked)


# ---------------------------------------------------------------------------
# First-party website analytics (api/analytics.py)
#
# POST /api/track is the public beacon from braimsec.world (sendBeacon,
# text/plain JSON so it stays a CORS-simple request). Strict allow-list
# validation; no IP/user-agent/input contents are ever stored.
# GET /api/analytics/summary accepts the master key or a dashboard
# password session; GET /analytics is the Arabic dashboard shell and
# GET /analytics/setup the one-time password setup page.
# ---------------------------------------------------------------------------

@app.post("/api/track", status_code=204)
@limiter.limit("60/minute")
async def track_event(request: Request):
    """Record one anonymous website event (public, rate-limited)."""
    raw = await request.body()
    if len(raw) > analyticsmod.MAX_BODY_BYTES:
        raise HTTPException(413, "Tracking payload too large")
    try:
        body = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Body must be JSON")
    try:
        row = analyticsmod.validate_event(body)
    except analyticsmod.AnalyticsError as e:
        raise HTTPException(400, str(e))
    analyticsmod.record_event(row)
    return Response(status_code=204)


@app.get("/api/analytics/summary")
@limiter.limit("30/minute")
def analytics_summary(request: Request):
    """Visitor dashboard numbers (master key or dashboard session)."""
    if getattr(request.state, "actor", "") != "owner":
        raise HTTPException(
            403, "Analytics summary requires the platform owner key")
    return analyticsmod.summary()


@app.get("/api/analytics/kpi")
@limiter.limit("30/minute")
def analytics_kpi(request: Request, month: str = ""):
    """Monthly KPI numbers (master key or dashboard session)."""
    if getattr(request.state, "actor", "") != "owner":
        raise HTTPException(
            403, "KPI dashboard requires the platform owner key")
    try:
        return kpimod.monthly_kpis(month or None)
    except ValueError:
        raise HTTPException(400, "month must be YYYY-MM")


@app.post("/api/analytics/kpi/goals")
@limiter.limit("10/minute")
async def analytics_kpi_goals(request: Request):
    """Edit initial KPI goals (master key or dashboard session)."""
    if getattr(request.state, "actor", "") != "owner":
        raise HTTPException(
            403, "KPI goals require the platform owner key")
    raw = await request.body()
    if len(raw) > 2048:
        raise HTTPException(413, "Payload too large")
    try:
        body = json.loads(raw or b"{}")
        goals = kpimod.set_goals(body.get("goals") or {})
    except (ValueError, TypeError) as e:
        raise HTTPException(400, str(e))
    return {"goals": goals}


@app.get("/analytics", response_class=HTMLResponse)
@limiter.limit("30/minute")
def analytics_dashboard(request: Request):
    """Arabic visitor dashboard (shell only; data needs login)."""
    return HTMLResponse(analyticsmod.dashboard_html(),
                        headers={"Cache-Control": "no-store",
                                 "X-Robots-Tag": "noindex, nofollow"})


@app.get("/analytics/setup", response_class=HTMLResponse)
@limiter.limit("30/minute")
def analytics_setup_page(request: Request):
    """One-time dashboard password setup page (token in query string)."""
    return HTMLResponse(analyticsmod.setup_html(),
                        headers={"Cache-Control": "no-store",
                                 "X-Robots-Tag": "noindex, nofollow",
                                 "Referrer-Policy": "no-referrer"})


@app.post("/api/analytics/setup")
@limiter.limit("5/minute")
async def analytics_setup(request: Request):
    """Set the dashboard password with a one-time setup token.

    Resetting an existing password additionally requires the master key.
    """
    raw = await request.body()
    if len(raw) > 2048:
        raise HTTPException(413, "Payload too large")
    try:
        body = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Body must be JSON")
    master_ok = secrets.compare_digest(
        request.headers.get("x-api-key", ""), API_KEY)
    try:
        analyticsmod.setup_password(body.get("token", ""),
                                    body.get("password", ""),
                                    master_ok=master_ok)
    except analyticsmod.AuthError as e:
        raise HTTPException(e.status, str(e))
    return {"ok": True}


@app.post("/api/analytics/login")
@limiter.limit("5/minute")
async def analytics_login(request: Request):
    """Dashboard password login; returns a short-lived session token."""
    raw = await request.body()
    if len(raw) > 2048:
        raise HTTPException(413, "Payload too large")
    try:
        body = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Body must be JSON")
    session = analyticsmod.login(body.get("password", ""))
    if session is None:
        raise HTTPException(401, "كلمة السر غلط")
    return {"session": session}


# ---------------------------------------------------------------------------
# Main-dashboard password login (api/dashboard_auth.py) — separate from
# the analytics password above. The session is read-only for the owner
# org (gate allow-list); writes still require a real API key.
# POST /api/dashboard/login|setup|logout are public at the gate with
# handler-enforced token/password checks + rate limits;
# GET /dashboard/setup is the one-time password setup page.
# ---------------------------------------------------------------------------

async def _dashboard_auth_body(request: Request) -> dict:
    raw = await request.body()
    if len(raw) > 2048:
        raise HTTPException(413, "Payload too large")
    try:
        body = json.loads(raw or b"{}")
    except (ValueError, UnicodeDecodeError):
        raise HTTPException(400, "Body must be JSON")
    if not isinstance(body, dict):
        raise HTTPException(400, "Body must be JSON")
    return body


@app.get("/dashboard/setup", response_class=HTMLResponse)
@limiter.limit("30/minute")
def dashboard_setup_page(request: Request):
    """One-time main-dashboard password setup page (token in query)."""
    return HTMLResponse(dashauthmod.setup_html(),
                        headers={"Cache-Control": "no-store",
                                 "X-Robots-Tag": "noindex, nofollow",
                                 "Referrer-Policy": "no-referrer"})


@app.post("/api/dashboard/setup")
@limiter.limit("5/minute")
async def dashboard_setup(request: Request):
    """Set the main-dashboard password with a one-time setup token.

    Resetting an existing password additionally requires the master key.
    """
    body = await _dashboard_auth_body(request)
    master_ok = secrets.compare_digest(
        request.headers.get("x-api-key", ""), API_KEY)
    try:
        dashauthmod.setup_password(body.get("token", ""),
                                   body.get("password", ""),
                                   master_ok=master_ok)
    except dashauthmod.AuthError as e:
        raise HTTPException(e.status, str(e))
    return {"ok": True}


@app.post("/api/dashboard/login")
@limiter.limit("5/minute")
async def dashboard_login(request: Request):
    """Main-dashboard password login; returns a read-only session token."""
    body = await _dashboard_auth_body(request)
    session = dashauthmod.login(body.get("password", ""))
    if session is None:
        raise HTTPException(401, "كلمة السر غلط")
    return {"session": session}


@app.post("/api/dashboard/logout")
@limiter.limit("30/minute")
async def dashboard_logout(request: Request):
    """Revoke the caller's own main-dashboard session token."""
    dashauthmod.revoke_session(
        request.headers.get("x-dashboard-session", ""))
    return {"ok": True}


@app.get("/api/scans/{scan_id}/report.pdf")
@limiter.limit("30/minute")
def scan_report_pdf(request: Request, scan_id: str):
    """CISO-grade PDF report (proposal Part 5).

    Pure function of stored scan data: no rescan, no LLM calls, no quota
    consumed. Deterministic per scan; ETag enables client caching.
    """
    import hashlib as _hashlib
    from datetime import datetime, timezone

    require_plan_feature(request, "pdf-reports", "PDF reports")
    db = get_db()
    pred, params = _scan_scope(request, "")
    scan = db.execute(f"SELECT * FROM scans WHERE id=? AND {pred}",
                      (scan_id, *params)).fetchone()
    if not scan:
        db.close()
        raise HTTPException(404, "Scan not found")
    scan = dict(scan)
    if scan["status"] != "done":
        db.close()
        raise HTTPException(409, "Scan not completed yet")
    findings = [dict(r) for r in db.execute(
        "SELECT id, tool, rule_id, severity, message, file, line, col,"
        " ai_verdict, ai_confidence, ai_explanation,"
        " fix_diff, fix_explanation, fix_confidence, fix_caveats"
        " FROM findings WHERE scan_id=?", (scan_id,)).fetchall()]
    # Baseline = latest done scan of the same project+target finished
    # BEFORE this one (never a newer scan: verification compares past ->
    # present, and a future baseline would invert fixed/new).
    prev_row = db.execute(
        "SELECT id, finished_at, total_findings FROM scans"
        " WHERE org_id=? AND target_name=? AND status='done' AND id!=?"
        " AND project_id IS ? AND finished_at < ?"
        " ORDER BY finished_at DESC LIMIT 1",
        (request.state.org_id, scan["target_name"], scan_id,
         scan.get("project_id"), scan.get("finished_at"))).fetchone()
    prev = None
    prev_findings = None
    if prev_row:
        prev = dict(prev_row)
        pc = db.execute(
            "SELECT severity, COUNT(*) c FROM findings WHERE scan_id=?"
            " GROUP BY severity", (prev["id"],)).fetchall()
        prev = {"scan_id": prev["id"], "finished_at": prev["finished_at"],
                "counts": {r["severity"]: r["c"] for r in pc},
                "grade": None}
        # grade of the previous report, recomputed deterministically
        # (v1.1 semantics: engine-reported errors only, no AI gate)
        perr = db.execute(
            "SELECT COUNT(*) c FROM findings WHERE scan_id=? AND severity='error'",
            (prev["scan_id"],)).fetchone()["c"]
        prev["grade"] = ("A" if perr == 0 else "B" if perr <= 2
                         else "C" if perr <= 5 else "D" if perr <= 10
                         else "F")
        prev_findings = [dict(r) for r in db.execute(
            "SELECT id, tool, rule_id, severity, message, file, line, col"
            " FROM findings WHERE scan_id=?",
            (prev["scan_id"],)).fetchall()]
    db.close()

    generated_at = datetime.now(timezone.utc).isoformat()
    try:
        report = build_report(scan, findings, prev=prev,
                              target_dir=scan.get("target_dir"),
                              generated_at=generated_at,
                              prev_findings=prev_findings)
        pdf = render_pdf(report)
    except ReportError as e:
        raise HTTPException(500, f"report refused: {e}")
    # ETag over the report content (+ generator version), not the PDF bytes:
    # the PDF embeds a fresh generation timestamp, but the report itself is
    # deterministic per (scan, generator version) — that is the cache key
    # from proposal §4.4.
    import json as _json
    from builder import REPORT_VERSION as _RV
    stable = dict(report)
    stable["meta"] = {k: v for k, v in report["meta"].items()
                      if k != "generated_at"}
    etag = _hashlib.sha256(
        _json.dumps(stable, sort_keys=True, default=str).encode()
        + b"|" + _RV.encode()).hexdigest()
    if request.headers.get("if-none-match") == etag:
        return Response(status_code=304)
    return Response(
        content=pdf, media_type="application/pdf",
        headers={"ETag": etag,
                 "Content-Disposition":
                 f'attachment; filename="braimsec-{scan_id}-report.pdf"'})


@app.post("/api/reports/executive")
@limiter.limit("30/minute")
async def executive_report_pdf(request: Request):
    """Manager-facing executive PDF (Arabic, deterministic).

    Plain-language posture, top-10 findings with practical
    recommendations, SOC 2 / ISO 27001 coverage, recent scans. Pure
    function of stored scan data: no rescan, no LLM calls, no quota
    consumed. Optional JSON body: {"project_id": ..., "days": 90}.
    Viewers may read.
    """
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - empty/malformed body -> defaults
        body = {}
    if not isinstance(body, dict):
        body = {}
    require_plan_feature(request, "pdf-reports", "PDF reports")
    project_id = body.get("project_id")
    try:
        days = int(body.get("days", 90))
    except (TypeError, ValueError):
        raise HTTPException(400, "days: integer >= 0 (0 = all time)")
    if days < 0:
        raise HTTPException(400, "days: >= 0 (0 = all time)")

    key_pid = getattr(request.state, "project_id", None)
    if key_pid and project_id and project_id != key_pid:
        raise HTTPException(
            403, "Project-scoped keys cannot query other projects")
    eff_project = key_pid or project_id
    # Shared with the scheduled-report driver (api/scheduled_reports.py):
    # one scope-collection path for on-demand and scheduled reports.
    from scheduled_reports import collect_report_inputs  # noqa: E402
    db = get_db()
    try:
        inputs = collect_report_inputs(db, request.state.org_id,
                                       eff_project, days)
    except KeyError:
        db.close()
        raise HTTPException(404, "Project not found")
    except ReportError:
        db.close()
        raise HTTPException(404, "No completed scans in scope")
    db.close()

    generated_at = datetime.now(timezone.utc).isoformat()
    try:
        report = build_executive_report(
            inputs["org_name"], inputs["project_name"], inputs["scans"],
            inputs["latest_findings"],
            prev_counts=inputs["prev_counts"],
            compliance=inputs["compliance"],
            generated_at=generated_at)
        pdf = render_executive_pdf(report)
    except ReportError as e:
        raise HTTPException(500, f"report refused: {e}")
    return Response(
        content=pdf, media_type="application/pdf",
        headers={"Content-Disposition":
                 'attachment; filename="braimsec-executive-report.pdf"'})


# ---------------------------------------------------------------------------
# Scheduled executive reports (weekly/monthly emailed PDFs)
# ---------------------------------------------------------------------------

def _validate_report_schedule_body(body: dict,
                                   partial: bool = False) -> dict:
    """Validate report-schedule fields; returns cleaned values. Raises 400."""
    from scheduled_reports import (VALID_REPORT_FREQUENCIES,  # noqa: E402
                                   compute_next_report_run)
    body = body or {}
    out: dict = {}

    def need(key, cond, msg):
        if key in body:
            if not cond(body[key]):
                raise HTTPException(400, f"{key}: {msg}")
            return body[key]
        if not partial:
            raise HTTPException(400, f"{key}: required")
        return None

    name = need("name",
                lambda v: isinstance(v, str) and 1 <= len(v.strip()) <= 80,
                "1-80 characters")
    if name is not None:
        out["name"] = name.strip()
    freq = need("frequency", lambda v: v in VALID_REPORT_FREQUENCIES,
                f"one of {VALID_REPORT_FREQUENCIES}")
    if freq is not None:
        out["frequency"] = freq
    rt = need("run_time", lambda v: isinstance(v, str),
              "HH:MM (00:00-23:59)")
    if rt is not None:
        out["run_time"] = rt.strip()
    if "weekday" in body:
        wd = body["weekday"]
        if wd is not None and not (isinstance(wd, int) and 0 <= wd <= 6):
            raise HTTPException(400, "weekday: 0=Monday..6=Sunday or null")
        out["weekday"] = wd
    elif not partial:
        out["weekday"] = None
    if "day_of_month" in body:
        dom = body["day_of_month"]
        if dom is not None and not (isinstance(dom, int)
                                    and 1 <= dom <= 28):
            raise HTTPException(400, "day_of_month: 1..28 or null")
        out["day_of_month"] = dom
    elif not partial:
        out["day_of_month"] = None
    tz = need("timezone", lambda v: isinstance(v, str) and v.strip(),
              "IANA timezone name")
    if tz is not None:
        out["timezone"] = tz.strip()
    if "project_id" in body:
        pid = body["project_id"]
        if pid is not None and not (isinstance(pid, str) and pid.strip()):
            raise HTTPException(400, "project_id: string id or null")
        out["project_id"] = (pid.strip() if isinstance(pid, str)
                             and pid.strip() else None)
    if "days" in body:
        try:
            days_v = int(body["days"])
        except (TypeError, ValueError):
            raise HTTPException(400, "days: integer >= 0 (0 = all time)")
        if days_v < 0:
            raise HTTPException(400, "days: >= 0 (0 = all time)")
        out["days"] = days_v
    elif not partial:
        out["days"] = 90
    if "enabled" in body:
        out["enabled"] = 1 if body["enabled"] else 0
    # Spec coherence (create only; PATCH probes the merged row instead).
    if not partial:
        if out.get("frequency") == "weekly" and out.get("weekday") is None:
            raise HTTPException(
                400, "weekday: required for weekly report schedules")
        if (out.get("frequency") == "monthly"
                and out.get("day_of_month") is None):
            raise HTTPException(
                400, "day_of_month: required for monthly report schedules")
        try:
            compute_next_report_run(out["frequency"], out["run_time"],
                                    out.get("weekday"),
                                    out.get("day_of_month"),
                                    out["timezone"])
        except ValueError as e:
            raise HTTPException(400, str(e))
    return out


def _report_schedule_row(row) -> dict:
    return dict(row)


def _check_report_project(db, org_id: str, project_id: str | None,
                          key_pid: str | None) -> str | None:
    """Resolve + validate the effective project for a report schedule.

    Project-scoped keys never reach this (``require_org_scope`` rejects
    them at the endpoint). An explicit project must belong to the org
    (404 otherwise); null means the whole org.
    """
    if key_pid and project_id and project_id != key_pid:
        raise HTTPException(
            403, "Project-scoped keys cannot use other projects")
    eff = key_pid or project_id
    if eff:
        prow = db.execute("SELECT id FROM projects WHERE id=? AND org_id=?",
                          (eff, org_id)).fetchone()
        if not prow:
            raise HTTPException(404, "Project not found")
    return eff


@app.post("/api/report-schedules")
@limiter.limit("30/minute")
async def create_report_schedule(request: Request):
    """Create a scheduled executive report (member+, org scope).

    ``frequency`` is weekly|monthly; weekly needs ``weekday`` (0=Monday),
    monthly needs ``day_of_month`` (1..28). ``project_id`` scopes the
    report to one project (null = whole org). The PDF is emailed to the
    org's ``/api/alert-emails`` recipients when the schedule fires.
    """
    from scheduled_reports import (compute_next_report_run,  # noqa: E402
                                   new_report_schedule_id)
    require_role(request, "member")
    require_org_scope(request)
    require_plan_feature(request, "pdf-reports", "PDF reports")
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    spec = _validate_report_schedule_body(body)
    db = get_db()
    eff_project = _check_report_project(db, request.state.org_id,
                                        spec.get("project_id"), None)
    sid = new_report_schedule_id()
    nxt = compute_next_report_run(spec["frequency"], spec["run_time"],
                                  spec.get("weekday"),
                                  spec.get("day_of_month"),
                                  spec["timezone"])
    db.execute(
        "INSERT INTO report_schedules (id, org_id, name, frequency,"
        " run_time, weekday, day_of_month, timezone, project_id, days,"
        " enabled, next_run_at, created_at)"
        " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (sid, request.state.org_id, spec["name"], spec["frequency"],
         spec["run_time"], spec.get("weekday"), spec.get("day_of_month"),
         spec["timezone"], eff_project, spec.get("days", 90),
         spec.get("enabled", 1), nxt, now()))
    db.commit()
    db.close()
    _audit(request, "report_schedule.created", "report_schedule", sid,
           {"name": spec["name"], "frequency": spec["frequency"]})
    return {"report_schedule_id": sid, "next_run_at": nxt}


@app.get("/api/report-schedules")
@limiter.limit("60/minute")
def list_report_schedules(request: Request):
    """List the org's report schedules (viewer+, org scope)."""
    require_org_scope(request)
    db = get_db()
    rows = db.execute(
        "SELECT * FROM report_schedules WHERE org_id=?"
        " ORDER BY created_at DESC",
        (request.state.org_id,)).fetchall()
    db.close()
    return [_report_schedule_row(r) for r in rows]


@app.get("/api/report-schedules/{schedule_id}")
@limiter.limit("60/minute")
def get_report_schedule(request: Request, schedule_id: str):
    """Fetch one report schedule (viewer+, org scope)."""
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT * FROM report_schedules WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    db.close()
    if not row:
        raise HTTPException(404, "Report schedule not found")
    return _report_schedule_row(row)


@app.patch("/api/report-schedules/{schedule_id}")
@limiter.limit("30/minute")
async def update_report_schedule(request: Request, schedule_id: str):
    """Update a report schedule (member+, org scope). Changing the cadence
    or timezone recomputes the next run from now."""
    from scheduled_reports import compute_next_report_run  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    try:
        body = await request.json()
    except Exception:  # noqa: BLE001 - malformed JSON
        body = {}
    db = get_db()
    row = db.execute("SELECT * FROM report_schedules WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Report schedule not found")
    sched = dict(row)
    spec = _validate_report_schedule_body(body, partial=True)
    if spec.get("enabled", sched.get("enabled")):
        # Editing/pausing stays free; an enabled schedule delivers PDFs.
        require_plan_feature(request, "pdf-reports", "PDF reports")
    if "project_id" in spec:
        spec["project_id"] = _check_report_project(
            db, request.state.org_id, spec["project_id"], None)
    merged = {**sched, **spec}
    if merged["frequency"] == "weekly" and merged.get("weekday") is None:
        db.close()
        raise HTTPException(
            400, "weekday: required for weekly report schedules")
    if (merged["frequency"] == "monthly"
            and merged.get("day_of_month") is None):
        db.close()
        raise HTTPException(
            400, "day_of_month: required for monthly report schedules")
    sets, params = [], []
    for key in ("name", "frequency", "run_time", "weekday", "day_of_month",
                "timezone", "project_id", "days", "enabled"):
        if key in spec:
            sets.append(f"{key}=?")
            params.append(spec[key])
    if any(k in spec for k in ("frequency", "run_time", "weekday",
                               "day_of_month", "timezone")):
        try:
            nxt = compute_next_report_run(
                merged["frequency"], merged["run_time"],
                merged.get("weekday"), merged.get("day_of_month"),
                merged["timezone"])
        except ValueError as e:
            db.close()
            raise HTTPException(400, str(e))
        sets.append("next_run_at=?")
        params.append(nxt)
    if sets:
        params.extend([schedule_id, request.state.org_id])
        db.execute(f"UPDATE report_schedules SET {', '.join(sets)}"
                   " WHERE id=? AND org_id=?", params)
        db.commit()
    db.close()
    _audit(request, "report_schedule.updated", "report_schedule", schedule_id,
           {"fields": sorted(spec.keys())})
    return get_report_schedule(request, schedule_id)


@app.delete("/api/report-schedules/{schedule_id}")
@limiter.limit("30/minute")
def delete_report_schedule(request: Request, schedule_id: str):
    """Delete a report schedule and its delivery history (member+)."""
    require_role(request, "member")
    require_org_scope(request)
    db = get_db()
    row = db.execute("SELECT project_id FROM report_schedules"
                     " WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    if not row:
        db.close()
        raise HTTPException(404, "Report schedule not found")
    db.execute("DELETE FROM notifications WHERE report_schedule_id=?",
               (schedule_id,))
    db.execute("DELETE FROM report_schedules WHERE id=?", (schedule_id,))
    db.commit()
    db.close()
    _audit(request, "report_schedule.deleted", "report_schedule",
           schedule_id, {})
    return {"report_schedule_id": schedule_id, "deleted": True}


@app.post("/api/report-schedules/{schedule_id}/run")
@limiter.limit("10/minute")
def run_report_schedule_endpoint(request: Request, schedule_id: str):
    """Trigger one immediate delivery of an enabled report schedule
    (member+). The regular cadence is untouched: ``next_run_at`` keeps
    its value."""
    from scheduled_reports import run_report_schedule_now  # noqa: E402
    require_role(request, "member")
    require_org_scope(request)
    require_plan_feature(request, "pdf-reports", "PDF reports")
    db = get_db()
    row = db.execute("SELECT project_id, enabled FROM report_schedules"
                     " WHERE id=? AND org_id=?",
                     (schedule_id, request.state.org_id)).fetchone()
    db.close()
    if not row:
        raise HTTPException(404, "Report schedule not found")
    try:
        out = run_report_schedule_now(schedule_id)
    except KeyError:
        raise HTTPException(404, "Report schedule not found")
    except ValueError as e:
        raise HTTPException(400, str(e))
    _audit(request, "report_schedule.run", "report_schedule", schedule_id,
           {"delivered": out.get("delivered")})
    return {"report_schedule_id": schedule_id, **out}


# ---------------------------------------------------------------------------
# Subscriptions (Phase 1): plans, current subscription, usage.
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# Public trial scans (no signup): scan a public repo, see a summary.
#
# Abuse controls are layered: the slowapi per-IP rate limit, a per-IP
# daily cap, and a global daily cap (trial_scans rows are the ledger).
# Trial scans run under a dedicated system org and do not consume its
# plan quota (consume_quota=False) — the caps here are the quota. Only a
# summary is ever exposed (severity counts + top findings); the full
# report stays behind signup.
# ---------------------------------------------------------------------------

TRIAL_ORG_NAME = "BraimSec Trial (system)"
TRIAL_PER_IP_DAILY = 3
TRIAL_GLOBAL_DAILY = 30
TRIAL_TOP_FINDINGS = 5
_TRIAL_SEV_RANK = {"error": 0, "critical": 0, "high": 1, "warning": 2,
                   "medium": 3, "note": 4, "info": 4, "low": 5}

# Rule packs overlap: two packs can flag the same line for the same issue
# (both GitHub-Actions pinning rules fire on every unpinned `uses:` line).
# For the public summary, findings sharing (file, line, family) count
# once. Distinct advisories on one line (different GHSA ids against one
# lockfile entry) are NOT duplicates and stay distinct.
_TRIAL_RULE_FAMILY = {
    "opt.rules.yaml.github-actions.security.github-actions-mutable-action-tag":
        "gha.action-not-pinned",
    "opt.rules-braimsec.braimsec.gha.unpinned-action": "gha.action-not-pinned",
    "opt.rules.javascript.browser.security.eval-detected":
        "js.eval-code-execution",
    "opt.rules.javascript.lang.security.audit.code-string-concat":
        "js.eval-code-execution",
    "opt.rules-braimsec.braimsec.inject.js-code-eval":
        "js.eval-code-execution",
    "opt.rules.generic.secrets.security.detected-private-key":
        "secret.private-key",
    "opt.rules.generic.secrets.gitleaks.private-key": "secret.private-key",
    "private-key": "secret.private-key",
}
_TRIAL_LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml",
                    "poetry.lock", "pipfile.lock", "composer.lock",
                    "gemfile.lock", "cargo.lock", "go.sum"}
_TRIAL_SOURCE_EXTS = (".py", ".js", ".ts", ".jsx", ".tsx", ".rb", ".go",
                      ".java", ".php")


def _trial_rel_path(file):
    """Repo-relative path for public display: findings are stored under
    <workdir>/src/... — never leak the server's upload layout."""
    if not file:
        return file
    if "/src/" in file and ("/uploads/" in file or "braimsec-" in file):
        return file.split("/src/", 1)[1]
    return file


def _trial_area_rank(rel_file):
    """Top-findings ordering: application source first, other files next,
    dependency lockfiles last (their advisories matter, but five lockfile
    rows in a row undersell a code scanner)."""
    base = (rel_file or "").rsplit("/", 1)[-1].lower()
    if base in _TRIAL_LOCKFILES:
        return 2
    if (rel_file or "").lower().endswith(_TRIAL_SOURCE_EXTS):
        return 0
    return 1


def _trial_org_id() -> str:
    db = get_db()
    try:
        row = db.execute("SELECT id FROM organizations WHERE name=?",
                         (TRIAL_ORG_NAME,)).fetchone()
    finally:
        db.close()
    if row:
        return row["id"]
    return create_org(TRIAL_ORG_NAME)


def _trial_counts(ip: str) -> tuple[int, int]:
    day_start = (datetime.now(timezone.utc).date().isoformat()
                 + "T00:00:00+00:00")
    db = get_db()
    try:
        per_ip = db.execute(
            "SELECT COUNT(*) AS c FROM trial_scans WHERE ip=?"
            " AND created_at>=?", (ip, day_start)).fetchone()["c"]
        total = db.execute(
            "SELECT COUNT(*) AS c FROM trial_scans WHERE created_at>=?",
            (day_start,)).fetchone()["c"]
    finally:
        db.close()
    return per_ip, total


@app.post("/api/trial/scans")
@limiter.limit("3/hour")
async def create_trial_scan(request: Request,
                            background_tasks: BackgroundTasks,
                            repo_url: str = Form(...),
                            permission_confirmed: str | None = Form(None)):
    """Start a free trial scan of a public GitHub/GitLab repository.

    ``permission_confirmed=true`` is required (the trial-page checkbox):
    the visitor confirms they own the repo or have permission to scan
    it. Checked first — a rejected request clones nothing and consumes
    none of the daily caps."""
    import shutil

    _require_permission_confirmed(permission_confirmed)

    from vcs import clone_public_repo, validate_repo_url
    try:
        url = validate_repo_url(repo_url)
    except ValueError as e:
        raise HTTPException(400, str(e))
    ip = get_remote_address(request)
    per_ip, total = _trial_counts(ip)
    if per_ip >= TRIAL_PER_IP_DAILY:
        raise HTTPException(
            429, "Daily trial limit reached for your network. "
                 "Create a free account to keep scanning.")
    if total >= TRIAL_GLOBAL_DAILY:
        raise HTTPException(
            429, "Trial capacity is full for today. "
                 "Create a free account to scan right away.")
    # Same shared-dir rule as zip uploads: the worker must see the target.
    base = shared_uploads_root() or tempfile.gettempdir()
    workdir = tempfile.mkdtemp(prefix="braimsec-trial-", dir=base)
    target_dir = os.path.join(workdir, "src")
    try:
        sha = clone_public_repo(url, target_dir)
    except RuntimeError as e:
        shutil.rmtree(workdir, ignore_errors=True)
        raise HTTPException(
            400, f"Could not clone that repository ({e}). "
                 "Only public repositories can be trial-scanned.")
    org_id = _trial_org_id()
    result = _new_scan(org_id, url[len("https://"):], target_dir, workdir,
                       background_tasks, consume_quota=False, commit_sha=sha)
    db = get_db()
    try:
        db.execute(
            "INSERT INTO trial_scans (scan_id, ip, repo_url, created_at)"
            " VALUES (?,?,?,?)",
            (result["scan_id"], ip, url, now()))
        db.commit()
    finally:
        db.close()
    return {"scan_id": result["scan_id"], "status": "queued",
            "poll_url": f"/api/trial/scans/{result['scan_id']}"}


def _trial_scan_public_payload(scan_id: str) -> dict:
    """Shared public payload for the trial scan JSON API and the shareable
    HTML report page. Exposes only counts + top findings — the same data
    the public JSON endpoint already serves."""

    db = get_db()
    try:
        trial = db.execute(
            "SELECT scan_id FROM trial_scans WHERE scan_id=?",
            (scan_id,)).fetchone()
        if not trial:
            raise HTTPException(404, "Trial scan not found")
        row = db.execute(
            "SELECT target_name, status, created_at, finished_at,"
            " total_findings, error FROM scans WHERE id=?",
            (scan_id,)).fetchone()
        if not row:
            raise HTTPException(404, "Trial scan not found")
        out = {"scan_id": scan_id, "target": row["target_name"],
               "status": row["status"], "created_at": row["created_at"],
               "finished_at": row["finished_at"]}
        if row["status"] == "failed":
            out["error"] = (row["error"] or "")[:200]
        if row["status"] == "done":
            raw = db.execute(
                "SELECT rule_id, severity, message, file, line"
                " FROM findings WHERE scan_id=?", (scan_id,)).fetchall()
            # Collapse cross-pack duplicates (same file, line and issue
            # family), keeping the highest severity per duplicate group.
            best = {}
            for f in raw:
                rel = _trial_rel_path(f["file"])
                fam = _TRIAL_RULE_FAMILY.get(f["rule_id"], f["rule_id"])
                key = (rel, f["line"], fam)
                item = {"rule_id": f["rule_id"],
                        "severity": f["severity"],
                        "message": f["message"],
                        "file": rel, "line": f["line"]}
                cur = best.get(key)
                if (cur is None or _TRIAL_SEV_RANK.get(
                        (f["severity"] or "").lower(), 9) < _TRIAL_SEV_RANK.get(
                        (cur["severity"] or "").lower(), 9)):
                    best[key] = item
            unique = list(best.values())
            summary = {}
            for f in unique:
                summary[f["severity"]] = summary.get(f["severity"], 0) + 1
            out["total_findings"] = len(unique)
            out["severity_summary"] = summary
            ranked = sorted(
                unique,
                key=lambda f: (_TRIAL_SEV_RANK.get(
                    (f["severity"] or "").lower(), 9),
                    _trial_area_rank(f["file"]),
                    f["file"] or "", f["line"] or 0))
            # Diversify: at most two findings per file in the top list,
            # backfilling in ranked order if that starves the list.
            top, per_file = [], {}
            for f in ranked:
                if len(top) >= TRIAL_TOP_FINDINGS:
                    break
                if per_file.get(f["file"], 0) >= 2:
                    continue
                per_file[f["file"]] = per_file.get(f["file"], 0) + 1
                top.append(f)
            if len(top) < min(TRIAL_TOP_FINDINGS, len(ranked)):
                chosen = {id(f) for f in top}
                for f in ranked:
                    if len(top) >= TRIAL_TOP_FINDINGS:
                        break
                    if id(f) not in chosen:
                        top.append(f)
            out["top_findings"] = top
            out["note"] = ("Summary only — create a free account for the "
                           "full report with fix suggestions.")
        return out
    finally:
        db.close()


@app.get("/api/trial/scans/{scan_id}")
@limiter.limit("60/minute")
def trial_scan_status(request: Request, scan_id: str):
    """Public summary of a trial scan (counts + top findings only)."""
    return _trial_scan_public_payload(scan_id)


@app.get("/api/trial/public-stats")
@limiter.limit("60/minute")
def trial_public_stats(request: Request):
    """Public aggregate trial counters for the social-proof badge.

    Totals only — no per-scan or per-lead data, safe to expose."""
    db = get_db()
    try:
        n = db.execute("SELECT COUNT(*) FROM trial_scans").fetchone()[0]
        done = db.execute(
            "SELECT COUNT(*) FROM trial_scans t JOIN scans s"
            " ON s.id=t.scan_id WHERE s.status='done'").fetchone()[0]
    finally:
        db.close()
    return {"trial_scans": n, "trial_scans_done": done}


@app.get("/trial/r/{scan_id}", response_class=HTMLResponse)
@limiter.limit("60/minute")
def trial_report_page(request: Request, scan_id: str):
    """Shareable read-only report page for a trial scan.

    Renders the exact same public payload as the JSON endpoint — no new
    data exposure. Visitors can share this link with their team.
    """
    import html as _html
    data = _trial_scan_public_payload(scan_id)
    target = _html.escape(str(data.get("target") or "repository"))
    sid = _html.escape(scan_id)
    status = data.get("status")
    if status == "done":
        n = data.get("total_findings", 0)
        title = "BraimSec scan report: %d finding%s in %s" % (
            n, "" if n == 1 else "s", target)
        chips = "".join(
            '<span class="chip">%s: %s</span>'
            % (_html.escape(str(k)), v)
            for k, v in (data.get("severity_summary") or {}).items())
        rows = "".join(
            '<div class="finding"><b>%s</b> %s<br><code>%s:%s</code><br>%s</div>'
            % (_html.escape(str(x.get("severity") or "")),
               _html.escape(str(x.get("rule_id") or "")),
               _html.escape(str(x.get("file") or "")),
               _html.escape(str(x.get("line") or "")),
               _html.escape(str(x.get("message") or "")))
            for x in (data.get("top_findings") or []))
        body = ("<h1>\U0001f6e1\U0000fe0f %s</h1>"
                "<p class=\"sub\">%s</p>"
                "<div>%s</div>%s"
                "<p class=\"sub\">%s</p>" % (
                    title, "Top findings from the free trial scan.",
                    chips, rows,
                    _html.escape(str(data.get("note") or ""))))
    elif status == "failed":
        title = "BraimSec scan report: failed"
        body = ("<h1>\U0001f6e1\U0000fe0f Scan failed</h1>"
                "<p class=\"sub\">The trial scan of %s could not complete.</p>"
                % target)
    else:
        title = "BraimSec scan report: in progress"
        body = ("<h1>\U0001f6e1\U0000fe0f Scan in progress</h1>"
                "<p class=\"sub\">The trial scan of %s is still running "
                "\u2014 <a href=\"/trial\">watch it on the trial page</a>.</p>"
                % target)
    return ("""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>""" + _html.escape(title) + """</title>
<meta property="og:title" content=\"""" + _html.escape(title) + """\">
<meta property="og:description" content="Free BraimSec trial security scan \u2014 no signup.">
<meta property="og:type" content="website">
<meta property="og:url" content="https://api.braimsec.world/trial/r/""" + sid + """\">
<meta property="og:image" content="https://api.braimsec.world/og.png">
<meta name="twitter:card" content="summary_large_image">
<style>
.skel{border:1px solid #2a3358;border-radius:8px;padding:18px;background:#121833;margin:12px 0}.skel i{display:block;height:13px;border-radius:6px;background:linear-gradient(90deg,#0b1020 25%,#1b2350 50%,#0b1020 75%);background-size:200% 100%;animation:sk 1.4s ease infinite;margin-bottom:11px}.skel i:last-child{width:55%;margin:0}@keyframes sk{from{background-position:200% 0}to{background-position:-200% 0}}@media(prefers-reduced-motion:reduce){.skel i{animation:none}}footer{border-top:1px solid #2a3358;margin-top:36px;padding-top:18px;font-size:13.5px;color:#93a1b5;line-height:2}a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #8fb0ff;outline-offset:3px}
body{font-family:system-ui,sans-serif;background:#0b1020;color:#e6e9f5;margin:0;
display:flex;justify-content:center;padding:40px 16px}
main{max-width:640px;width:100%;min-width:0} h1{font-size:24px} p.sub{color:#9aa3c7}
.chip{display:inline-block;padding:2px 10px;border-radius:99px;margin:2px;background:#1b2350;font-size:13px}
.finding{border:1px solid #2a3358;border-radius:8px;padding:10px 12px;margin:8px 0;font-size:14px;overflow-wrap:anywhere}
.finding b{color:#ffb4b4} code{color:#9fd0ff} a{color:#8fb0ff}
.cta{margin-top:18px;border:1px solid #4f6df5;border-radius:10px;padding:14px;background:#121a3a}
</style></head><body><main>""" + body + """
<div class="cta"><b>Want the full report with AI fix suggestions?</b><br>
<span style="color:#9aa3c7;font-size:14px">Create a free account at
<a href="https://braimsec.world">braimsec.world</a> \u2014 or
<a href="/trial">run your own free trial scan</a>.</span></div>
</main></body></html>""")


def _alert_owner_new_lead(email: str, scan_id: str | None,
                            repo_url: str | None):
    """Ping the owner the moment a NEW trial lead is captured (best-effort).

    Uses the owner org's own alert channels (dashboard: alert emails +
    Telegram chats, managed with the owner key) so Mahmoud controls the
    recipients. Never raises.
    """
    # Shared owner-channel sender: enabled alert emails only (the
    # dashboard toggle is the opt-out), HTML-escaped body, Telegram
    # chats — identical semantics to the critical-error alerts.
    from error_alerts import send_owner_channels  # noqa: E402
    detail = email
    if repo_url:
        detail += f" — {repo_url}"
    text = (f"New trial lead: {detail}\n"
            f"Report email sent to the lead automatically.")
    try:
        send_owner_channels("New BraimSec trial lead", text,
                            telegram_prefix="\U0001f3af ")
    except Exception:  # noqa: BLE001 - owner alert must never raise
        log.exception("trial lead owner alert failed")


def _build_trial_lead_email(target, findings, lang="en"):
    """Build the trial follow-up email: returns (subject, text, html).

    Pure function of its inputs so the dashboard preview endpoint renders
    exactly what the background task sends to leads. Bilingual: "ar" for
    Arabic-speaking leads, English otherwise.
    """
    ar = (lang == "ar")
    summary = {}
    for f in findings:
        summary[f["severity"]] = summary.get(f["severity"], 0) + 1
    if findings:
        lines = [f"  [{f['severity']}] {f['rule_id']} \u2014 "
                 f"{f['file']}:{f['line']}\n    {f['message'] or ''}"
                 for f in findings]
        if ar:
            detail = ("\u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0646\u062a\u0627\u0626\u062c "
                      "\u0627\u0644\u0643\u0627\u0645\u0644\u0629 \u0644ـ %s:\n\n%s\n\n"
                      % (target, "\n".join(lines)))
        else:
            detail = ("Full findings list for %s:\n\n%s\n\n"
                      % (target, "\n".join(lines)))
        detail_html = ("<p>%s <b>%s</b>:</p><ul>%s</ul>"
                       % ("\u0642\u0627\u0626\u0645\u0629 \u0627\u0644\u0646\u062a\u0627\u0626\u062c "
                          "\u0627\u0644\u0643\u0627\u0645\u0644\u0629 \u0644ـ" if ar
                          else "Full findings list for",
                          target, "".join(
                           "<li><b>[%s]</b> %s<br><code>%s:%s</code><br>%s</li>"
                           % (f["severity"], f["rule_id"], f["file"],
                              f["line"], f["message"] or "")
                           for f in findings)))
    elif target:
        if ar:
            detail = ("\u0641\u062d\u0635 %s \u0645\u0627 \u0632\u0627\u0644 "
                      "\u062c\u0627\u0631\u064a\u0627\u064b \u2014 "
                      "\u062a\u0627\u0628\u0639 \u0627\u0643\u062a\u0645\u0627\u0644\u0647 "
                      "\u0639\u0644\u0649 https://api.braimsec.world/trial.\n" % target)
            detail_html = ("<p>\u0641\u062d\u0635 <b>%s</b> "
                           "\u0645\u0627 \u0632\u0627\u0644 \u062c\u0627\u0631\u064a\u0627\u064b "
                           "\u2014 \u062a\u0627\u0628\u0639 \u0627\u0643\u062a\u0645\u0627\u0644\u0647 "
                           "\u0639\u0644\u0649 \u0635\u0641\u062d\u0629 \u0627\u0644\u062a\u062c\u0631\u0628\u0629.</p>"
                           % target)
        else:
            detail = ("Your scan of %s is still running \u2014 open "
                      "https://api.braimsec.world/trial to watch it finish.\n"
                      % target)
            detail_html = ("<p>Your scan of <b>%s</b> is still running \u2014 "
                           "watch it finish on the trial page.</p>" % target)
    else:
        if ar:
            detail = ("\u0634\u0643\u0631\u0627\u064b \u0644\u062a\u062c\u0631\u0628\u0629 "
                      "BraimSec \u2014 \u0627\u0641\u062d\u0635 \u0623\u064a "
                      "\u0645\u0633\u062a\u0648\u062f\u0639 \u0639\u0627\u0645 \u0639\u0644\u0649 "
                      "https://api.braimsec.world/trial\u060c \u0628\u0644\u0627 "
                      "\u062a\u0633\u062c\u064a\u0644.\n")
            detail_html = ("<p>\u0634\u0643\u0631\u0627\u064b \u0644\u062a\u062c\u0631\u0628\u0629 "
                           "BraimSec \u2014 \u0627\u0641\u062d\u0635 \u0623\u064a "
                           "\u0645\u0633\u062a\u0648\u062f\u0639 \u0639\u0627\u0645 "
                           "\u0639\u0644\u0649 \u0635\u0641\u062d\u0629 "
                           "\u0627\u0644\u062a\u062c\u0631\u0628\u0629\u060c "
                           "\u0628\u0644\u0627 \u062a\u0633\u062c\u064a\u0644.</p>")
        else:
            detail = ("Thanks for trying BraimSec \u2014 scan any public repo at "
                      "https://api.braimsec.world/trial, no signup needed.\n")
            detail_html = ("<p>Thanks for trying BraimSec \u2014 scan any public "
                           "repo on the trial page, no signup needed.</p>")
    n = sum(summary.values())
    if ar:
        subject = ("\u062a\u0642\u0631\u064a\u0631 \u0641\u062d\u0635 "
                   "BraimSec \u0627\u0644\u062a\u062c\u0631\u064a\u0628\u064a "
                   "(%d %s)" % (n, "\u0646\u062a\u064a\u062c\u0629"
                               if n == 1 else "\u0646\u062a\u0627\u0626\u062c"))
        text = ("\u0645\u0631\u062d\u0628\u0627\u064b\u060c\n\n%s\n"
                "\u0647\u0644 \u062a\u0631\u064a\u062f \u0627\u0642\u062a\u0631\u0627\u062d\u0627\u062a "
                "\u0625\u0635\u0644\u0627\u062d \u0628\u0627\u0644\u0630\u0643\u0627\u0621 "
                "\u0627\u0644\u0627\u0635\u0637\u0646\u0627\u0639\u064a "
                "\u0648\u062a\u0642\u0631\u064a\u0631 PDF\u061f "
                "\u0623\u0646\u0634\u0626 \u062d\u0633\u0627\u0628\u0627\u064b "
                "\u0645\u062c\u0627\u0646\u064a\u0627\u064b \u0639\u0644\u0649 "
                "https://braimsec.world \u2014 \u0643\u0644 \u0627\u0644\u062e\u0637\u0637 "
                "\u062a\u0628\u062f\u0623 \u0628\u062a\u062c\u0631\u0628\u0629 "
                "\u0645\u062c\u0627\u0646\u064a\u0629 \u0644\u0645\u062f\u0629 7 "
                "\u0623\u064a\u0627\u0645.\n\n\u2014 \u0641\u0631\u064a\u0642 BraimSec\n"
                % detail)
        html = ("<p dir=\"rtl\">\u0645\u0631\u062d\u0628\u0627\u064b\u060c</p>"
                "%s<p dir=\"rtl\">\u0647\u0644 \u062a\u0631\u064a\u062f "
                "\u0627\u0642\u062a\u0631\u0627\u062d\u0627\u062a "
                "\u0625\u0635\u0644\u0627\u062d \u0628\u0627\u0644\u0630\u0643\u0627\u0621 "
                "\u0627\u0644\u0627\u0635\u0637\u0646\u0627\u0639\u064a "
                "\u0648\u062a\u0642\u0631\u064a\u0631 PDF\u061f "
                "\u0623\u0646\u0634\u0626 \u062d\u0633\u0627\u0628\u0627\u064b "
                "\u0645\u062c\u0627\u0646\u064a\u0627\u064b \u0639\u0644\u0649 "
                "<a href=\"https://braimsec.world\">braimsec.world</a> "
                "\u2014 \u0643\u0644 \u0627\u0644\u062e\u0637\u0637 "
                "\u062a\u0628\u062f\u0623 \u0628\u062a\u062c\u0631\u0628\u0629 "
                "\u0645\u062c\u0627\u0646\u064a\u0629 \u0644\u0645\u062f\u0629 7 "
                "\u0623\u064a\u0627\u0645.</p>"
                "<p dir=\"rtl\">\u2014 \u0641\u0631\u064a\u0642 BraimSec</p>"
                % detail_html)
    else:
        subject = "Your BraimSec trial scan report (%d finding%s)" % (
            n, "" if n == 1 else "s")
        text = ("Hi,\n\n%s\n"
                "Want AI fix suggestions and a PDF report? Create a free "
                "account at https://braimsec.world \u2014 every plan starts "
                "with a 7-day free trial.\n\n\u2014 The BraimSec team\n"
                % detail)
        html = ("<p>Hi,</p>%s<p>Want AI fix suggestions and a PDF report? "
                "Create a free account at "
                "<a href=\"https://braimsec.world\">braimsec.world</a> "
                "\u2014 every plan starts with a 7-day free trial.</p>"
                "<p>\u2014 The BraimSec team</p>" % detail_html)
    return subject, text, html

# Sample data for the owner-only email preview (dashboard "preview" button).
_TRIAL_PREVIEW_SAMPLE = [
    {"severity": "high", "rule_id": "python.django.security.injection",
     "file": "shop/views.py", "line": 87,
     "message": "Possible SQL injection via raw query string formatting."},
    {"severity": "medium", "rule_id": "javascript.lang.security.audit",
     "file": "static/app.js", "line": 204,
     "message": "Use of eval() with dynamic input."},
    {"severity": "medium", "rule_id": "generic.secrets",
     "file": ".env.example", "line": 3,
     "message": "Hardcoded secret pattern detected."},
    {"severity": "low", "rule_id": "dockerfile.security.missing-user",
     "file": "Dockerfile", "line": 1,
     "message": "Base image uses the mutable 'latest' tag."},
]


def _send_trial_lead_report(email: str, scan_id: str | None):
    """Email the trial lead their full findings list (best-effort).

    Runs as a background task after POST /api/trial/leads. Never raises:
    the lead row is already stored; a failed email just leaves emailed_at
    NULL so ops can see it was not delivered.
    """
    from email_alerts import send_email  # noqa: E402
    target, findings, lang = None, [], "en"
    if scan_id:
        db = get_db()
        try:
            row = db.execute(
                "SELECT s.target_name, s.status FROM scans s"
                " JOIN trial_scans t ON t.scan_id=s.id WHERE t.scan_id=?",
                (scan_id,)).fetchone()
            if row and row["status"] == "done":
                target = row["target_name"]
                for f in db.execute(
                        "SELECT rule_id, severity, message, file, line"
                        " FROM findings WHERE scan_id=? ORDER BY"
                        " severity, file, line LIMIT 100", (scan_id,)):
                    findings.append({
                        "rule_id": f["rule_id"], "severity": f["severity"],
                        "message": f["message"],
                        "file": _trial_rel_path(f["file"]), "line": f["line"]})
            lrow = db.execute(
                "SELECT lang FROM trial_leads WHERE email=? AND "
                "(scan_id=? OR (scan_id IS NULL AND ? IS NULL))",
                (email, scan_id, scan_id)).fetchone()
            if lrow and lrow["lang"] == "ar":
                lang = "ar"
        finally:
            db.close()
    subject, text, html = _build_trial_lead_email(target, findings, lang)
    ok, _, _ = send_email(email, subject, text, html)
    if ok and scan_id:
        db = get_db()
        try:
            db.execute(
                "UPDATE trial_leads SET emailed_at=? WHERE email=? AND "
                "(scan_id=? OR (scan_id IS NULL AND ? IS NULL))",
                (now(), email, scan_id, scan_id))
            db.commit()
        finally:
            db.close()

def _valid_lead_email(email: str) -> bool:
    """Minimal sanity check for trial lead capture (no regex import needed)."""
    e = (email or "").strip()
    if len(e) > 254 or e.count("@") != 1:
        return False
    local, domain = e.split("@")
    return bool(local) and "." in domain and len(domain) >= 3


@app.post("/api/trial/leads")
@limiter.limit("10/hour")
async def create_trial_lead(request: Request,
                            background_tasks: BackgroundTasks,
                            email: str = Form(...),
                            scan_id: str = Form(""),
                            lang: str = Form("en")):
    """Capture an email on the /trial CTA after a scan completes.

    Public (the visitor has no account yet); heavily rate-limited. Stores
    one row per (email, scan_id) for sales follow-up — no email is sent.
    """
    email = (email or "").strip().lower()
    if not _valid_lead_email(email):
        raise HTTPException(400, "Please enter a valid email address.")
    lang = "ar" if (lang or "").strip().lower() == "ar" else "en"
    db = get_db()
    try:
        if scan_id:
            trial = db.execute(
                "SELECT scan_id FROM trial_scans WHERE scan_id=?",
                (scan_id,)).fetchone()
            if not trial:
                raise HTTPException(404, "Trial scan not found")
        else:
            scan_id = None
        cur = db.execute(
            "INSERT OR IGNORE INTO trial_leads (email, scan_id, ip, created_at,"
            " lang) VALUES (?,?,?,?,?)",
            (email, scan_id, get_remote_address(request), now(), lang))
        db.commit()
        is_new = cur.rowcount > 0
        repo_url = None
        if scan_id:
            trow = db.execute(
                "SELECT repo_url FROM trial_scans WHERE scan_id=?",
                (scan_id,)).fetchone()
            repo_url = trow["repo_url"] if trow else None
    finally:
        db.close()
    # Best-effort follow-up email; never blocks or breaks the capture.
    background_tasks.add_task(_send_trial_lead_report, email,
                             scan_id or None)
    if is_new:
        background_tasks.add_task(_alert_owner_new_lead, email,
                                 scan_id or None, repo_url)
    return {"ok": True}


@app.get("/api/trial/leads")
@limiter.limit("60/minute")
def list_trial_leads(request: Request, limit: int = 100):
    """List captured trial leads (owner-only, for sales follow-up).

    Trial leads are pre-account, so they belong to the business owner,
    not to any customer org: only owner-role keys can list them.
    """
    require_org_scope(request)
    require_role(request, "owner")
    limit = max(1, min(int(limit), 500))
    db = get_db()
    try:
        rows = db.execute(
            "SELECT l.email, l.scan_id, t.repo_url, l.created_at,"
            " l.emailed_at FROM trial_leads l"
            " LEFT JOIN trial_scans t ON t.scan_id=l.scan_id"
            " ORDER BY l.created_at DESC LIMIT ?", (limit,)).fetchall()
        return {"leads": [
            {"email": r["email"], "scan_id": r["scan_id"],
             "repo_url": r["repo_url"], "created_at": r["created_at"],
             "emailed": bool(r["emailed_at"])} for r in rows]}
    finally:
        db.close()


@app.get("/api/trial/email-preview")
@limiter.limit("60/minute")
def trial_email_preview(request: Request, lang: str = "ar"):
    """Owner-only preview of the trial follow-up email.

    Renders the exact same builder the background task uses, with sample
    findings — so what the owner sees in the dashboard is what leads
    actually receive.
    """
    require_org_scope(request)
    require_role(request, "owner")
    lang = "ar" if (lang or "").lower() == "ar" else "en"
    subject, text, html = _build_trial_lead_email(
        "demo/example-repo", list(_TRIAL_PREVIEW_SAMPLE), lang)
    return {"subject": subject, "text": text, "html": html, "lang": lang}


@app.get("/api/trial/leads.csv")
@limiter.limit("60/minute")
def export_trial_leads(request: Request):
    """Download captured trial leads as CSV (owner-only)."""
    import csv
    import io
    require_org_scope(request)
    require_role(request, "owner")
    db = get_db()
    try:
        rows = db.execute(
            "SELECT l.email, l.scan_id, t.repo_url, l.created_at,"
            " l.emailed_at, l.reminded_at, l.lang FROM trial_leads l"
            " LEFT JOIN trial_scans t ON t.scan_id=l.scan_id"
            " ORDER BY l.created_at DESC").fetchall()
    finally:
        db.close()
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["email", "scan_id", "repo_url", "created_at", "emailed_at",
                "reminded_at", "lang"])
    for r in rows:
        w.writerow([_csv_cell(r["email"]), _csv_cell(r["scan_id"]),
                    _csv_cell(r["repo_url"]), _csv_cell(r["created_at"]),
                    _csv_cell(r["emailed_at"]), _csv_cell(r["reminded_at"]),
                    _csv_cell(r["lang"])])
    return Response(content=buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition":
                             "attachment; filename=trial-leads.csv"})


@app.get("/api/trial/stats")
@limiter.limit("60/minute")
def trial_funnel_stats(request: Request):
    """Trial funnel overview (owner-only): scans -> leads -> conversion."""
    require_org_scope(request)
    require_role(request, "owner")
    db = get_db()
    try:
        scans = db.execute(
            "SELECT COUNT(*) AS c FROM trial_scans").fetchone()["c"]
        done = db.execute(
            "SELECT COUNT(*) AS c FROM trial_scans t JOIN scans s"
            " ON s.id=t.scan_id WHERE s.status='done'").fetchone()["c"]
        leads = db.execute(
            "SELECT COUNT(*) AS c FROM trial_leads").fetchone()["c"]
    finally:
        db.close()
    return {"trial_scans": scans, "trial_scans_done": done,
            "leads": leads,
            "conversion_pct": round(100.0 * leads / done, 1) if done else 0.0}


@app.get("/trial", response_class=HTMLResponse)
def trial_page(request: Request):
    """Public no-signup trial scan page.

    Error/fallback states: calm message + retry that keeps progress;
    draft (repo/email/scan id/step) in localStorage so a dropped
    connection loses nothing; back / save-and-exit / resume; honest
    cancel + data text; funnel events via first-party analytics
    (event name + path only, never typed contents).
    """
    return """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>BraimSec — Free trial scan</title>
<meta name="description" content="Paste a public GitHub or GitLab repository URL and get a free security scan summary in minutes. No signup, no card.">
<meta property="og:title" content="BraimSec — Free trial security scan">
<meta property="og:description" content="Paste a public repo URL and get a security scan summary in minutes. No signup, no card.">
<meta property="og:type" content="website">
<meta property="og:url" content="https://api.braimsec.world/trial">
<meta property="og:image" content="https://api.braimsec.world/og.png">
<meta name="twitter:card" content="summary_large_image">
<meta name="twitter:title" content="BraimSec — Free trial security scan">
<meta name="twitter:description" content="Paste a public repo URL and get a security scan summary in minutes. No signup, no card.">
<meta name="twitter:image" content="https://api.braimsec.world/og.png">
<style>
.skel{border:1px solid #2a3358;border-radius:8px;padding:18px;background:#121833;margin:12px 0}.skel i{display:block;height:13px;border-radius:6px;background:linear-gradient(90deg,#0b1020 25%,#1b2350 50%,#0b1020 75%);background-size:200% 100%;animation:sk 1.4s ease infinite;margin-bottom:11px}.skel i:last-child{width:55%;margin:0}@keyframes sk{from{background-position:200% 0}to{background-position:-200% 0}}@media(prefers-reduced-motion:reduce){.skel i{animation:none}}footer{border-top:1px solid #2a3358;margin-top:36px;padding-top:18px;font-size:13.5px;color:#93a1b5;line-height:2}a:focus-visible,button:focus-visible,input:focus-visible{outline:2px solid #8fb0ff;outline-offset:3px}
body{font-family:system-ui,sans-serif;background:#0b1020;color:#e6e9f5;
margin:0;display:flex;justify-content:center;padding:40px 16px}
main{max-width:640px;width:100%}
h1{font-size:26px} p.sub{color:#9aa3c7}
form{display:flex;gap:8px;margin:20px 0;flex-wrap:wrap}
form label{flex:1 1 100%}
input{flex:1 1 12rem;min-width:0;padding:12px;border-radius:8px;border:1px solid #2a3358;
background:#121833;color:#e6e9f5;font-size:15px}
button{padding:12px 18px;border:0;border-radius:8px;background:#4f6df5;
color:#fff;font-size:15px;cursor:pointer;flex:none;min-height:44px}
button:disabled{opacity:.5}
.chip{display:inline-block;padding:2px 10px;border-radius:99px;margin:2px;
background:#1b2350;font-size:13px}
.finding{border:1px solid #2a3358;border-radius:8px;padding:10px 12px;
margin:8px 0;font-size:14px}
.finding b{color:#ffb4b4} code{color:#9fd0ff}
#status{margin:14px 0;color:#c8ceea} a{color:#8fb0ff}
#pbar{display:none;height:10px;border-radius:99px;background:#1b2350;overflow:hidden;margin:12px 0}
#pfill{height:100%;width:0;border-radius:99px;background:linear-gradient(90deg,#4f6df5,#8fb0ff);transition:width 1.4s ease}
.priv{font-size:13px;color:#8b93b8;margin:4px 0 0;line-height:1.6}
.counter{font-size:14px;color:#c8ceea;margin:14px 0 0}
#faq{margin-top:26px} #faq h3{font-size:16px;color:#e6e9f5}
details{border:1px solid #2a3358;border-radius:8px;padding:10px 12px;margin:8px 0;font-size:14px}
summary{cursor:pointer;font-weight:600;color:#c8ceea}
details p{color:#9aa3c7;margin:8px 0 2px;line-height:1.6}
.btn2{padding:10px 14px;border:1px solid #2a3358;border-radius:8px;background:#1b2350;color:#e6e9f5;font-size:14px;cursor:pointer;margin:4px 4px 0 0}
#lang-btn{position:fixed;top:12px;inset-inline-end:12px;background:#1b2350;
border:1px solid #2a3358;color:#e6e9f5;padding:8px 14px;border-radius:99px;
font-size:13px;cursor:pointer}
#steps{display:flex;gap:8px;list-style:none;padding:0;margin:16px 0;font-size:13px;color:#8b93b8}
#steps li{flex:1;text-align:center;padding:8px 4px;border:1px solid #2a3358;border-radius:8px}
#steps li[aria-current="step"]{color:#fff;border-color:#4f6df5;background:#16204d}
.box{border:1px solid #2a3358;border-radius:10px;padding:14px;margin:14px 0;background:#101736;font-size:14px;line-height:1.7}
#errbox{display:none;border-color:#8a5a2b;background:#241a10}
#draftbox{display:none;border-color:#4f6df5}
.num{direction:ltr;unicode-bidi:isolate}
form label.perm{flex:1 1 100%;display:flex;gap:10px;align-items:flex-start;font-size:14px;line-height:1.6;color:#c8ceea;cursor:pointer}
form label.perm input{flex:none;width:20px;height:20px;margin-top:2px;accent-color:#4f6df5}
@media(max-width:640px){body{padding:28px 16px}h1{font-size:25px;line-height:1.3;margin:0 0 12px;padding-inline-end:76px;box-sizing:border-box}form{gap:10px;margin:16px 0}input{flex:1 1 100%;min-height:54px;padding:14px 16px;font-size:16px}button{min-height:48px}form>button{flex:1 1 100%;width:100%;min-height:56px;font-size:17px;font-weight:700}.btn2{min-height:48px}#lang-btn{min-height:44px}#steps{margin:14px 0}}
</style></head><body>
<button id="lang-btn">عربي</button>
<main>
<h1 id="t-h1">🛡️ BraimSec — free trial scan</h1>
<p class="sub" id="t-sub"></p>
<ol id="steps" aria-label="Trial steps">
<li id="step-1" aria-current="step"></li>
<li id="step-2"></li>
<li id="step-3"></li>
</ol>
<p class="priv" id="t-priv"></p>
<p class="priv" id="t-secure" role="note"></p>
<p class="counter" id="t-count"></p>
<div class="box" id="draftbox" role="status">
<span id="draft-msg"></span><br>
<button class="btn2" id="draft-resume" type="button"></button>
<button class="btn2" id="draft-clear" type="button"></button>
</div>
<form id="f"><label class="priv" for="u" id="t-url-label"></label>
<input id="u" type="url" required dir="ltr" autocomplete="off" spellcheck="false"
placeholder="https://github.com/owner/repo" aria-describedby="t-limits">
<label class="perm" for="perm"><input id="perm" type="checkbox" required>
<span id="t-perm"></span></label>
<button id="b" type="submit">Scan</button></form>
<p><button class="btn2" id="demo-b" type="button">⚡</button>
<button class="btn2" id="back-b" type="button" hidden></button>
<button class="btn2" id="save-exit-b" type="button"></button>
<button class="btn2" id="stop-b" type="button" hidden></button></p>
<div id="status" role="status" aria-live="polite"></div>
<div class="box" id="errbox" role="alert">
<span id="err-msg"></span><br>
<button class="btn2" id="retry-b" type="button"></button>
</div>
<div id="pbar" role="progressbar" aria-valuemin="0" aria-valuemax="100"
aria-valuenow="0" aria-label="Scan progress"><div id="pfill"></div></div>
<div id="skel" class="skel" hidden aria-hidden="true"><i></i><i></i><i></i></div>
<div id="out"></div>
<div class="box" id="t-terms"></div>
<div class="box" id="wa-box">
<span id="wa-msg"></span><br>
<a class="btn2" id="wa-link" target="_blank" rel="noopener"
href="https://wa.me/96176084582?text=%D8%A3%D9%87%D9%84%D8%A7%D9%8B%20BraimSec%D8%8C%20%D8%A8%D8%AF%D9%8A%20%D9%85%D8%B3%D8%A7%D8%B9%D8%AF%D8%A9%20%D8%A8%D8%A7%D9%84%D8%AA%D8%AC%D8%B1%D8%A8%D8%A9%20%D8%A7%D9%84%D9%85%D8%AC%D8%A7%D9%86%D9%8A%D8%A9"></a>
<span id="wa-loading" role="status" aria-live="polite"></span>
</div>
<p class="sub" id="t-limits"></p>
<div id="faq"><h3 id="t-faq-t"></h3>
<details><summary id="t-fq1"></summary><p id="t-fa1"></p></details>
<details><summary id="t-fq2"></summary><p id="t-fa2"></p></details>
<details><summary id="t-fq3"></summary><p id="t-fa3"></p></details>
<details><summary id="t-fq4"></summary><p id="t-fa4"></p></details>
<details><summary id="t-fq5"></summary><p id="t-fa5"></p></details>
<details><summary id="t-fq6"></summary><p id="t-fa6"></p></details>
</div>
<footer><a href="https://braimsec.world/">BraimSec</a> · <a href="https://braimsec.world/pricing.html">Pricing</a> · <a href="https://braimsec.world/status.html">Status</a> · <a href="https://braimsec.world/privacy.html">Privacy</a> · <a href="https://braimsec.world/terms.html">Terms</a> · <a href="https://braimsec.world/refunds.html">Refunds &amp; cancellation</a><br><a href="mailto:support@braimsec.world">support@braimsec.world</a> · <a href="https://wa.me/96176084582" target="_blank" rel="noopener">WhatsApp</a><br>© 2026 Braim</footer>
<script>
const STR={
en:{sub:"Paste a public GitHub or GitLab repository URL and get a security scan summary in a few minutes. No signup, no card.",
scan:"Scan",limits:'Trial limits: <span class="num">3</span> scans per network per day. ZIP upload needs a <a href="/">free account</a>: .zip only, up to <span class="num">50</span> MB compressed / <span class="num">500</span> MB extracted, <span class="num">10,000</span> entries max; code is scanned in isolation and deleted afterwards.',
starting:"Starting scan…",complete:"✅ Scan complete",findings:"findings in",
failed:"The scan could not complete. Your input is saved below — you can retry without retyping.",
scanning:"⏳ Scanning",cantake:"(this can take a few minutes)",
slow:"Still working — larger repos take longer. You can leave this page; your draft is saved and you can resume from the same point.",
cta_t:"Want the full report?",cta_d:"Leave your email and get the complete findings with AI fix suggestions.",
cta_b:"Send me the report",sending:"Sending…",cta_ok:"Done — we will be in touch soon.",
err_calm:"Something interrupted the connection. Nothing you typed is lost — press retry and we continue from the same point.",
retry:"↻ Retry",back:"← Back to step 1",save_exit:"💾 Save draft & exit",
saved:"Draft saved on this device. Come back any time and resume from the same point.",
stop:"Stop watching",stopped:"Stopped watching. The scan may still finish on the server; your draft is kept so you can check again.",
draft_found:"We found a saved draft from your last visit.",
resume:"Resume where I left off",clear_draft:"Discard draft",
url_label:"Public repository URL",
perm:"I confirm I own this repository or have permission to scan it.",
perm_required:"Please confirm you own this repository or have permission to scan it before starting.",
steps:["1 · Repository","2 · Scan","3 · Report"],
steps_label:"Trial steps",progress_label:"Scan progress",
privacy:"🔒 Privacy: we clone, scan, then delete — your code is never stored.",
secure:"🔐 Encrypted & secure connection: this page and the scan request travel over HTTPS (TLS), so nobody on the network can read them. Your code is deleted after the scan; only the findings summary (and your email, if you leave it) is kept. Entry points are rate-limited to stop abuse.",
checks:"100+ checks: leaked secrets, injection flaws, insecure configs & more.",
counter:"🔥 {n} free trial scans completed so far",counter_early:"🌱 Be among the first to try the free scan",
rescan:"🔁 Rescan",share:"🔗 Share report",copied:"Link copied ✓",demo:"⚡ Try a demo repo",
terms:"<b>Trial terms, exactly:</b> without an account — <span class='num'>3</span> scans per network per day, severity counts + top <span class='num'>5</span> findings, no card. With a free account — a <span class='num'>7</span>-day full-feature Pro trial starts at signup (no card). When it ends you fall back to free quotas automatically; nothing is charged and your data is kept. Upgrade any time from <a href='https://braimsec.world/pricing.html'>pricing</a>.",
wa_msg:"Questions? Message us on WhatsApp — a human replies, starting with: «أهلاً فيك بمنصة BraimSec 👋 كيف فينا نساعدك؟» (no automatic messages are sent to you).",
wa_b:"💬 WhatsApp us",wa_loading:"Opening WhatsApp…",
faq_t:"Common questions",fq1:"What happens to my code?",fa1:"We shallow-clone the repo, run the scan, then delete everything. Your code is never stored or used for anything else.",
fq2:"What are the trial limits?",fa2:"3 scans per network per day. Each scan shows severity counts and the top 5 findings. ZIP upload is available with a free account: .zip only, 50 MB compressed, 500 MB extracted, 10,000 entries, 100 MB per file; oversized or unsafe archives are rejected and sources are deleted after scanning.",
fq3:"How long does a scan take?",fa3:"Usually a few minutes depending on repo size. You can watch the progress live on this page, or save your draft and come back.",
fq4:"What do I get with a free account?",fa4:"The full findings list (up to 100), AI fix suggestions for each issue, and a PDF report — every account starts with a 7-day full-feature Pro trial, no card.",
fq5:"How do I cancel instantly?",fa5:"No card is taken for the trial, so there is nothing to charge. With an account: open the dashboard, Billing tab, press «Cancel subscription» — it takes effect immediately, access continues until the trial/period end, then free quotas apply and your data is kept.",
fq6:"How do I delete my account and data?",fa6:"In the dashboard Billing tab press «Delete account & data» and confirm by typing DELETE. Your account, keys, scans and findings are removed from the live database at once; encrypted backups rotate out within 7 daily copies. This cannot be undone.",
toggle:"عربي"},
ar:{sub:"الصق رابط مستودع عام على GitHub أو GitLab واحصل على ملخص فحص أمني خلال دقائق. بلا تسجيل، بلا بطاقة.",
scan:"افحص",limits:'حدود التجربة: <span class="num">3</span> فحوصات لكل شبكة يومياً. رفع ZIP يحتاج <a href="/">حساباً مجانياً</a>: ملف .zip فقط، حتى <span class="num">50</span> MB مضغوطاً / <span class="num">500</span> MB بعد الفك، و<span class="num">10,000</span> ملف كحد أقصى؛ يُفحص الكود بعزل ثم يُحذف.',
starting:"جارٍ بدء الفحص…",complete:"✅ اكتمل الفحص",findings:"نتيجة في",
failed:"ما قدر الفحص يكتمل. إدخالك محفوظ تحت — فيك تعيد المحاولة بلا ما تكتب من جديد.",
scanning:"⏳ جارٍ فحص",cantake:"(قد يستغرق بضع دقائق)",
slow:"لسا شغال — المستودعات الكبيرة بتاخد وقت أطول. فيك تترك الصفحة؛ مسودتك محفوظة وبتكمل من نفس النقطة.",
cta_t:"تريد التقرير الكامل؟",cta_d:"اترك بريدك الإلكتروني واحصل على كل النتائج مع اقتراحات الذكاء الاصطناعي.",
cta_b:"أرسل لي التقرير",sending:"جارٍ الإرسال…",cta_ok:"تم — سنتواصل معك قريباً.",
err_calm:"صار انقطاع بالاتصال. ما ضاع شي من إدخالك — اضغط إعادة المحاولة ومنكمل من نفس النقطة.",
retry:"↻ إعادة المحاولة",back:"→ رجوع للخطوة 1",save_exit:"💾 احفظ المسودة واخرج",
saved:"انحفظت المسودة على هالجهاز. ارجع أي وقت وكمل من نفس النقطة.",
stop:"إيقاف المتابعة",stopped:"وقفت المتابعة. الفحص ممكن يكمل عالسيرفر؛ مسودتك محفوظة لتتحقق لاحقاً.",
draft_found:"لقينا مسودة محفوظة من زيارتك الماضية.",
resume:"كمل من وين وقفت",clear_draft:"احذف المسودة",
url_label:"رابط المستودع العام",
perm:"أؤكد أنني أملك هذا المستودع أو لديّ إذن بفحصه.",
perm_required:"رجاءً أكّد أنك تملك هذا المستودع أو لديك إذن بفحصه قبل البدء.",
steps:["1 · المستودع","2 · الفحص","3 · التقرير"],
steps_label:"خطوات التجربة",progress_label:"تقدم الفحص",
privacy:"🔒 خصوصيتك: ننسخ المستودع، نفحصه، ثم نحذفه — كودك لا يُخزَّن أبداً.",
secure:"🔐 اتصال مشفر وآمن: هالصفحة وطلب الفحص بينتقلوا عبر HTTPS (TLS)، فما حدا عالشبكة بيقدر يقراهن. كودك بينحذف بعد الفحص؛ بيبقى بس ملخص النتائج (وإيميلك إذا تركتو). نقاط الدخول محدودة المعدل لمنع إساءة الاستخدام.",
checks:"أكثر من 100 فحص: أسرار مسرَّبة، ثغرات حقن، إعدادات غير آمنة والمزيد.",
counter:"🔥 {n} فحصاً تجريبياً مجانياً حتى الآن",counter_early:"🌱 كن من أوائل من يجرّب الفحص المجاني",
rescan:"🔁 إعادة الفحص",share:"🔗 مشاركة التقرير",copied:"تم نسخ الرابط ✓",demo:"⚡ جرّب مستودعاً تجريبياً",
terms:"<b>شروط التجربة بدقة:</b> بلا حساب — <span class='num'>3</span> فحوصات لكل شبكة يومياً، عدد النتائج حسب الخطورة + أهم <span class='num'>5</span> نتائج، بلا بطاقة. مع حساب مجاني — تجربة Pro كاملة الميزات <span class='num'>7</span> أيام بتبدأ عند التسجيل (بلا بطاقة). بس تخلص بترجع تلقائياً لحدود الخطة المجانية؛ ما بينخصم شي وبياناتك بتبقى. الترقية أي وقت من <a href='https://braimsec.world/pricing.html'>الأسعار</a>.",
wa_msg:"عندك سؤال؟ راسلنا واتساب — بيرد عليك إنسان، وبيبدأ بـ: «أهلاً فيك بمنصة BraimSec 👋 كيف فينا نساعدك؟» (ما منبعتلك رسائل تلقائية).",
wa_b:"💬 راسلنا واتساب",wa_loading:"عم نفتح واتساب…",
faq_t:"أسئلة شائعة",fq1:"شو بيصير بالكود تبعي؟",fa1:"مننسخ المستودع نسخة سطحية، منشغّل الفحص، ثم منحذف كل شي. كودك لا يُخزَّن أبداً ولا يُستخدم لأي شي ثانٍ.",
fq2:"شو حدود التجربة؟",fa2:"3 فحوصات لكل شبكة يومياً. كل فحص بيعرض عدد النتائج حسب الخطورة وأهم 5 نتائج. رفع ZIP متاح مع حساب مجاني: .zip فقط، 50 MB مضغوطاً، 500 MB بعد الفك، 10,000 ملف، و100 MB للملف الواحد؛ الأرشيفات الأكبر أو غير الآمنة تُرفض والمصادر تُحذف بعد الفحص.",
fq3:"قديش بياخد الفحص؟",fa3:"عادة بضع دقائق حسب حجم المستودع. فيك تتابع التقدم مباشرة بهالصفحة، أو تحفظ مسودتك وترجع.",
fq4:"شو بحصل مع حساب مجاني؟",fa4:"قائمة النتائج الكاملة (حتى 100)، اقتراحات إصلاح بالذكاء الاصطناعي لكل ثغرة، وتقرير PDF — كل حساب بيبدأ بتجربة Pro كاملة 7 أيام، بلا بطاقة.",
fq5:"كيف بلغي فوراً؟",fa5:"ما مناخد بطاقة بالتجربة، فما في شي ينخصم. مع حساب: افتح اللوحة، تبويب الاشتراك، اضغط «إلغاء الاشتراك فوراً» — بيتنفذ مباشرة، وبيبقى الوصول لنهاية التجربة/الفترة، بعدين حدود الخطة المجانية وبياناتك بتبقى.",
fq6:"كيف بحذف حسابي وبياناتي؟",fa6:"بلوحة التحكم، تبويب الاشتراك، اضغط «حذف الحساب والبيانات» وأكّد بكتابة DELETE. حسابك ومفاتيحك وفحوصاتك ونتائجك بينحذفوا من قاعدة البيانات الحية فوراً؛ النسخ الاحتياطية المشفرة بتطلع من التداول خلال 7 نسخ يومية. هالشي ما بيتراجع.",
toggle:"EN"}};
const QS=new URLSearchParams(location.search);
let LANG=(QS.get("lang")==="ar"||QS.get("lang")==="en")?QS.get("lang"):(localStorage.getItem("braimsec_trial_lang")||((navigator.language||"en").startsWith("ar")?"ar":"en"));
const T=k=>(STR[LANG]&&STR[LANG][k])||STR.en[k]||k;
const $=id=>document.getElementById(id);
let LASTN=null,PC=0,LASTU="",SCAN_ID="",STEP=1,POLLING=false,STARTED_AT=0,RETRY_FN=null;
/* Funnel events: name + path only, never typed contents, no IP stored. */
function track(ev){
try{
if(navigator.doNotTrack==="1"||window.doNotTrack==="1")return;
let vid=localStorage.getItem("bs_vid");
if(!vid){vid=(window.crypto&&crypto.randomUUID)?crypto.randomUUID():"v"+Math.random().toString(36).slice(2,18);localStorage.setItem("bs_vid",vid);}
const payload=JSON.stringify({event:ev,path:"/trial",referrer_domain:"",visitor_id:vid,
device:((window.matchMedia&&matchMedia("(pointer: coarse)").matches)||window.innerWidth<768)?"mobile":"desktop"});
if(navigator.sendBeacon&&navigator.sendBeacon("/api/track",new Blob([payload],{type:"text/plain"})))return;
fetch("/api/track",{method:"POST",body:payload,keepalive:true,headers:{"Content-Type":"text/plain"}}).catch(()=>{});
}catch(e){}}
/* Draft: survives disconnects/reloads on this device only. */
const DRAFT_KEY="braimsec_trial_draft";
function saveDraft(extra){
try{const d=Object.assign({repo:$("u").value||"",scan_id:SCAN_ID,step:STEP,ts:Date.now()},extra||{});
localStorage.setItem(DRAFT_KEY,JSON.stringify(d));}catch(e){}}
function loadDraft(){try{return JSON.parse(localStorage.getItem(DRAFT_KEY)||"null")}catch(e){return null}}
function clearDraft(){try{localStorage.removeItem(DRAFT_KEY)}catch(e){}}
function setStep(n){
STEP=n;
for(let i=1;i<=3;i++){const el=$("step-"+i);
if(i===n)el.setAttribute("aria-current","step");else el.removeAttribute("aria-current");}
$("back-b").hidden=n===1;saveDraft();}
function showErr(retryFn){
$("err-msg").textContent=T("err_calm");
$("errbox").style.display="block";RETRY_FN=retryFn||null;
$("retry-b").textContent=T("retry");}
function hideErr(){$("errbox").style.display="none";RETRY_FN=null;}
$("retry-b").addEventListener("click",()=>{track("trial_retry");hideErr();if(RETRY_FN)RETRY_FN();});
window.addEventListener("offline",()=>showErr(()=>{if(SCAN_ID&&POLLING)poll(SCAN_ID);}));
window.addEventListener("online",()=>hideErr());
function renderCount(){const el=$("t-count");
el.textContent=LASTN>=10?T("counter").replace("{n}",LASTN):T("counter_early");}
function applyLang(){
document.documentElement.lang=LANG;document.documentElement.dir=LANG==="ar"?"rtl":"ltr";
$("t-h1").textContent=LANG==="ar"?"🛡️ BraimSec — فحص تجريبي مجاني":"🛡️ BraimSec — free trial scan";
$("t-sub").textContent=T("sub");
$("t-priv").textContent=T("privacy")+" "+T("checks");
$("t-secure").textContent=T("secure");
$("b").textContent=T("scan");
$("t-limits").innerHTML=T("limits");
$("t-terms").innerHTML=T("terms");
$("wa-msg").textContent=T("wa_msg");
$("wa-link").textContent=T("wa_b");
$("lang-btn").textContent=T("toggle");
$("demo-b").textContent=T("demo");
$("back-b").textContent=T("back");
$("save-exit-b").textContent=T("save_exit");
$("stop-b").textContent=T("stop");
$("retry-b").textContent=T("retry");
$("t-url-label").textContent=T("url_label");
$("t-perm").textContent=T("perm");
$("draft-msg").textContent=T("draft_found");
$("draft-resume").textContent=T("resume");
$("draft-clear").textContent=T("clear_draft");
$("steps").setAttribute("aria-label",T("steps_label"));
$("pbar").setAttribute("aria-label",T("progress_label"));
T("steps").forEach((label,i)=>{$("step-"+(i+1)).textContent=label;});
$("t-faq-t").textContent=T("faq_t");
for(let i=1;i<=6;i++){$("t-fq"+i).textContent=T("fq"+i);$("t-fa"+i).textContent=T("fa"+i);}
if(LASTN!==null)renderCount();}
$("lang-btn").addEventListener("click",()=>{
LANG=LANG==="ar"?"en":"ar";localStorage.setItem("braimsec_trial_lang",LANG);applyLang();});
applyLang();
const f=$("f"),b=$("b"),s=$("status"),o=$("out");
const DEMO_URL="https://github.com/appsecco/dvna";
fetch("/api/trial/public-stats").then(r=>r.json()).then(st=>{
LASTN=st.trial_scans_done||0;renderCount();}).catch(()=>{});
/* Prefill: ?repo= wins, then saved draft. Nothing runs automatically. */
const PREFILL=QS.get("repo")||QS.get("repo_url")||"";
const draft=loadDraft();
if(/^https:\\/\\/(github|gitlab)\\.com\\//.test(PREFILL)){$("u").value=PREFILL;saveDraft();}
if(QS.get("permission_confirmed")==="true")$("perm").checked=true;
else if(draft&&(draft.repo||draft.scan_id)){
$("u").value=draft.repo||"";
$("draftbox").style.display="block";}
$("draft-resume").addEventListener("click",()=>{
$("draftbox").style.display="none";
if(draft&&draft.scan_id){SCAN_ID=draft.scan_id;setStep(2);POLLING=true;
$("stop-b").hidden=false;b.disabled=true;STARTED_AT=Date.now();poll(SCAN_ID);}
else{$("u").focus();}});
$("draft-clear").addEventListener("click",()=>{
clearDraft();$("draftbox").style.display="none";$("u").value="";SCAN_ID="";setStep(1);});
$("u").addEventListener("input",()=>saveDraft());
$("demo-b").addEventListener("click",()=>{$("u").value=DEMO_URL;$("perm").checked=false;saveDraft();$("perm").focus();});
$("back-b").addEventListener("click",()=>{
POLLING=false;$("stop-b").hidden=true;b.disabled=false;hideErr();
setStep(1);$("u").focus();window.scrollTo(0,0);});
$("save-exit-b").addEventListener("click",()=>{
saveDraft();s.textContent=T("saved");});
$("stop-b").addEventListener("click",()=>{
POLLING=false;$("stop-b").hidden=true;b.disabled=false;
track("trial_cancel");s.textContent=T("stopped");saveDraft();});
$("wa-link").addEventListener("click",()=>{
$("wa-loading").textContent=T("wa_loading");
setTimeout(()=>{$("wa-loading").textContent="";},4000);});
function esc(t){const d=document.createElement("div");d.textContent=t;return d.innerHTML}
/* FastAPI 422 detail is an array of {msg,...} — flatten, never
   "[object Object]" in the status line. */
function detailText(d){if(!d)return"";if(typeof d==="string")return d;
if(Array.isArray(d))return d.map(x=>(x&&x.msg)?x.msg:String(x)).join("; ");
return String(d.msg||d)}
async function fetchTimeout(url,opts,ms){
const ctl=new AbortController();const timer=setTimeout(()=>ctl.abort(),ms);
try{return await fetch(url,Object.assign({},opts,{signal:ctl.signal}));}
finally{clearTimeout(timer);}}
f.addEventListener("submit",async e=>{e.preventDefault();hideErr();
if(!$("perm").checked){s.textContent=T("perm_required");$("perm").focus();return}
b.disabled=true;o.innerHTML="";PC=0;
LASTU=$("u").value;SCAN_ID="";setStep(2);saveDraft();
$("pbar").style.display="none";$("skel").hidden=true;$("pfill").style.width="0";
$("pbar").setAttribute("aria-valuenow","0");
s.textContent=T("starting");track("trial_step_start");
try{
const r=await fetchTimeout("/api/trial/scans",{method:"POST",
body:new URLSearchParams({repo_url:LASTU,permission_confirmed:"true"})},30000);
const j=await r.json();
if(!r.ok){track("trial_step_fail");
s.textContent=(detailText(j.detail)||T("failed"));b.disabled=false;setStep(1);
showErr(()=>f.requestSubmit());return}
SCAN_ID=j.scan_id;saveDraft();POLLING=true;STARTED_AT=Date.now();
$("stop-b").hidden=false;poll(SCAN_ID);
}catch(err){track("trial_step_fail");b.disabled=false;setStep(1);
showErr(()=>f.requestSubmit());}});
async function poll(id){
if(!POLLING)return;
PC++;
const pb=$("pbar"),pf=$("pfill");
let j;
try{
const r=await fetchTimeout("/api/trial/scans/"+id,{},15000);
j=await r.json();
if(!r.ok)throw new Error("http "+r.status);
}catch(err){track("trial_step_fail");
showErr(()=>{POLLING=true;poll(id);});return}
hideErr();
if(j.status==="done"){
POLLING=false;$("stop-b").hidden=true;pb.style.display="none";$("skel").hidden=true;setStep(3);
track("trial_step_complete");
s.innerHTML=T("complete")+" — <b class='num'>"+j.total_findings+"</b> "+T("findings")+" <bdi dir='ltr'>"+esc(j.target)+"</bdi>";
let h="";
for(const [k,v] of Object.entries(j.severity_summary||{}))
h+='<span class="chip" role="note" aria-label="'+esc(k)+": "+v+'">'+esc(k)+': <span class="num">'+v+"</span></span>";
o.innerHTML=h+(j.top_findings||[]).map(x=>
'<div class="finding"><b>'+esc(x.severity)+"</b> "+esc(x.rule_id)+
"<br><code dir='ltr'>"+esc(x.file)+":"+x.line+"</code><br>"+esc(x.message||"")+"</div>").join("")
+"<p>"+esc(j.note||"")+"</p>"
+'<div style="border:1px solid #4f6df5;border-radius:10px;padding:14px;margin-top:12px;background:#121a3a">'
+"<b>"+T("cta_t")+"</b><br>"
+'<span style="color:#9aa3c7;font-size:14px">'+T("cta_d")+"</span>"
+'<form id="lead-f" style="display:flex;gap:8px;margin-top:10px">'
+'<input id="lead-e" type="email" required dir="ltr" autocomplete="email" placeholder="you@company.com" style="flex:1;padding:10px;border-radius:8px;border:1px solid #2a3358;background:#0b1020;color:#e6e9f5">'
+'<button type="submit">'+T("cta_b")+"</button></form>"
+'<div id="lead-m" role="status" aria-live="polite" style="margin-top:8px;font-size:14px"></div></div>'
+'<div style="margin-top:10px"><button class="btn2" id="rs-b">'+T("rescan")+"</button>"
+'<button class="btn2" id="sh-b">'+T("share")+"</button>"
+'<span id="sh-m" style="margin-inline-start:8px;font-size:13px;color:#8fb0ff"></span></div>';
const leadDraft=(loadDraft()||{}).email||"";
if(leadDraft)$("lead-e").value=leadDraft;
$("lead-e").addEventListener("input",ev=>saveDraft({email:ev.target.value}));
$("rs-b").addEventListener("click",()=>{
$("u").value=LASTU;f.requestSubmit();window.scrollTo(0,0);});
$("sh-b").addEventListener("click",async()=>{
const url=location.origin+"/trial/r/"+id;
try{await navigator.clipboard.writeText(url);
$("sh-m").textContent=T("copied");}
catch(e){$("sh-m").textContent=url;}});
var lf=$("lead-f");
lf.addEventListener("submit",async ev=>{ev.preventDefault();
var m=$("lead-m");m.textContent=T("sending");
try{var rr=await fetchTimeout("/api/trial/leads",{method:"POST",
body:new URLSearchParams({email:$("lead-e").value,scan_id:id,lang:LANG})},20000);
if(rr.ok){m.textContent=T("cta_ok");lf.style.display="none";clearDraft();}
else{var jj=await rr.json();m.textContent=""+(detailText(jj.detail)||rr.status);
showErr(()=>lf.requestSubmit());}}
catch(e){showErr(()=>lf.requestSubmit());}});
b.disabled=false;return}
if(j.status==="failed"){POLLING=false;$("stop-b").hidden=true;
pb.style.display="none";track("trial_step_fail");
s.textContent=T("failed")+(j.error?" ("+j.error+")":"");
b.disabled=false;setStep(1);showErr(()=>f.requestSubmit());return}
pb.style.display="block";$("skel").hidden=false;
const pct=Math.min(96,8+PC*11);
pf.style.width=pct+"%";pb.setAttribute("aria-valuenow",String(pct));
const slow=Date.now()-STARTED_AT>120000;
s.textContent=T("scanning")+" — "+j.status+" "+T("cantake")+(slow?" "+T("slow"):"");
setTimeout(()=>poll(id),4000)}
</script></main></body></html>"""

@app.get("/api/plans")
def api_plans():
    """Public plan catalog. Prices are placeholders until customer interviews."""
    return list_plans()


@app.get("/api/health")
@limiter.limit("60/minute")
def api_health(request: Request):
    """Public liveness/readiness probe for load balancers and monitors.

    No auth by design (probes can't carry API keys); reveals only component
    statuses, never secrets. 200 = all components healthy, 503 otherwise.
    """
    checks = {}
    try:
        db = get_db()
        db.execute("SELECT 1").fetchone()
        db.close()
        checks["database"] = "ok"
    except Exception as e:  # noqa: BLE001 - health must report, not raise
        checks["database"] = f"error: {type(e).__name__}"
    if queue_enabled():
        try:
            conn = celery_app.broker_connection()
            conn.ensure_connection(max_retries=1)
            conn.release()
            checks["broker"] = "ok"
        except Exception as e:  # noqa: BLE001 - health must report, not raise
            checks["broker"] = f"error: {type(e).__name__}"
    else:
        checks["broker"] = "inline-mode"
    # Worker liveness via the braimsec.heartbeat stamp (beat: every 60s).
    # Fresh (<3 min) = a worker is consuming tasks; stale = workers dead or
    # stuck; unknown = no stamp yet (fresh deploy, grace period).
    if queue_enabled():
        try:
            from datetime import datetime, timezone
            db = get_db()
            row = db.execute(
                "SELECT last_beat_at FROM worker_heartbeat WHERE id=1"
            ).fetchone()
            db.close()
            if row and row["last_beat_at"]:
                age_s = (datetime.now(timezone.utc)
                         - datetime.fromisoformat(row["last_beat_at"])).total_seconds()
                checks["worker"] = ("ok" if age_s < 180
                                    else f"stale: last beat {int(age_s)}s ago")
            else:
                checks["worker"] = "unknown: no heartbeat yet"
        except Exception as e:  # noqa: BLE001 - health must report, not raise
            checks["worker"] = f"error: {type(e).__name__}"
    else:
        checks["worker"] = "inline-mode"
    def _health_ok(v):
        return v == "ok" or v == "inline-mode" or v.startswith("unknown")
    healthy = all(_health_ok(v) for v in checks.values())
    return JSONResponse(
        {"status": "ok" if healthy else "degraded", "checks": checks},
        status_code=200 if healthy else 503,
    )


# ---------------------------------------------------------------------------
# NOWPayments crypto checkout (USDT). DRAFT — see nowpayments_pay module.
# Deploy-time env: NOWPAYMENTS_API_KEY, NOWPAYMENTS_IPN_SECRET, PUBLIC_BASE_URL
# ---------------------------------------------------------------------------
@app.post("/api/checkout/crypto")
@limiter.limit("10/minute")
async def crypto_checkout(request: Request):
    """Create a hosted NOWPayments invoice for a public tier.

    Public (new customers have no API key yet); rate-limited to 10/min/IP.
    Body: {tier: starter|pro|advanced, cycle: monthly|annual, email: str}
    Returns: {invoice_url, invoice_id, order_id, api_key}

    Key delivery: a fresh API key is provisioned for NEW orgs and returned
    here, shown once — the buyer saves it before paying (it works on the
    free tier until the IPN upgrades the plan). Renewals reuse the existing
    org (same email) and get api_key=null: they already have a key.
    """
    api_key = os.environ.get("NOWPAYMENTS_API_KEY", "")
    if not api_key:
        raise HTTPException(503, "Crypto checkout is not configured yet")
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    tier = str(body.get("tier", "")).lower()
    cycle = str(body.get("cycle", "")).lower()
    email = str(body.get("email", "")).strip()
    entry = nowpay.catalog_entry(tier, cycle)
    if not entry:
        raise HTTPException(400, "Unknown tier/cycle")
    if "@" not in email or len(email) > 254:
        raise HTTPException(400, "A valid email is required")
    usd_price, _plan = entry

    org_id = nowpay.find_org_by_email(email)
    raw_key = None
    if org_id is None:
        org_id = create_org(email)
        raw_key = provision_key(org_id, name="checkout")
    ensure_subscription(org_id)
    order_id = nowpay.make_order_id(tier, cycle, org_id)
    base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    ipn_url = f"{base}/api/webhooks/nowpayments" if base else ""
    success_url = f"{base}/checkout/success?order_id={order_id}" if base else ""
    cancel_url = f"{base}/pricing" if base else ""
    try:
        invoice = nowpay.create_invoice(
            api_key, usd_price, order_id,
            f"BraimSec {tier.title()} ({cycle})",
            ipn_url, success_url, cancel_url)
    except Exception as e:
        raise HTTPException(502, f"Payment provider error: {e}")
    invoice_id = str(invoice.get("id"))
    nowpay.record_invoice(invoice_id, order_id, org_id, tier, cycle,
                          usd_price, customer_email=email)
    return {"invoice_url": invoice.get("invoice_url"),
            "invoice_id": invoice_id, "order_id": order_id,
            "amount_usd": usd_price, "pay_currency": nowpay.PAY_CURRENCY,
            "api_key": raw_key,
            "key_note": ("Save this API key now — it is shown only once."
                         if raw_key else
                         "Use the API key from your previous checkout.")}


# ---------------------------------------------------------------------------
# Paddle card checkout session. The site calls this first, then opens the
# Paddle.js overlay with the returned price_id + custom_data. The webhook
# (/api/webhooks/paddle) attributes the subscription back via custom_data.
# Deploy-time env: PADDLE_PRICE_MAP (JSON price_id -> [tier, cycle]).
# ---------------------------------------------------------------------------
@app.post("/api/checkout/paddle")
@limiter.limit("10/minute")
async def paddle_checkout(request: Request):
    """Start a Paddle card checkout session for a public tier.

    Public (new customers have no API key yet); rate-limited to 10/min/IP.
    Body: {tier: starter|pro|advanced, cycle: monthly|annual, email: str}
    Returns: {price_id, custom_data, api_key}

    Key delivery mirrors the crypto checkout: a fresh API key is
    provisioned for NEW orgs and returned once (shown before payment; it
    works on the free tier until the Paddle webhook upgrades the plan).
    Renewals reuse the existing org (same email) and get api_key=null.
    """
    pmap = paddlepay.price_map()
    if not pmap:
        raise HTTPException(503, "Card checkout is not configured yet")
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    tier = str(body.get("tier", "")).lower()
    cycle = str(body.get("cycle", "")).lower()
    email = str(body.get("email", "")).strip()
    entry = paddlepay.entry_for_tier_cycle(tier, cycle, pmap)
    if not entry:
        raise HTTPException(400, "Unknown tier/cycle")
    if "@" not in email or len(email) > 254:
        raise HTTPException(400, "A valid email is required")
    price_id, _plan = entry

    org_id = nowpay.find_org_by_email(email)
    raw_key = None
    if org_id is None:
        org_id = create_org(email)
        raw_key = provision_key(org_id, name="checkout")
    ensure_subscription(org_id)
    return {"price_id": price_id,
            "custom_data": {"org_id": org_id, "tier": tier,
                            "cycle": cycle, "email": email},
            "api_key": raw_key,
            "key_note": ("Save this API key now — it is shown only once."
                         if raw_key else
                         "Use the API key from your previous checkout.")}


@app.get("/api/checkout/status")
@limiter.limit("30/minute")
async def checkout_status(request: Request, order_id: str = ""):
    """Public order status for the success page. Keyed by the unguessable
    order_id (8 random hex chars); reveals only that order's own state."""
    st = nowpay.get_order_status(order_id) if order_id else None
    if not st:
        raise HTTPException(404, "Unknown order")
    return {"order_id": st["order_id"], "pay_status": st["pay_status"],
            "tier": st["tier"], "cycle": st["cycle"],
            "amount_usd": st["amount_usd"],
            "plan": st["plan_id"], "subscription": st["sub_status"],
            "period_end": st["current_period_end"]}


@app.get("/checkout/success", response_class=HTMLResponse)
async def checkout_success(request: Request):
    """Post-payment landing page. NOWPayments redirects here with
    ?order_id=... — the page polls /api/checkout/status and shows the
    activation state. The API key itself was shown at checkout time."""
    return """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>BraimSec — Payment status</title>
<style>body{font-family:system-ui,sans-serif;background:#0b1020;color:#e8ecf4;
display:flex;justify-content:center;padding:48px 16px;margin:0}
.card{max-width:560px;background:#131a30;border:1px solid #24304f;border-radius:12px;
padding:32px}h1{font-size:22px;margin:0 0 12px}.ok{color:#4ade80}.wait{color:#fbbf24}
code{background:#0b1020;padding:2px 8px;border-radius:6px;font-size:13px}
p{line-height:1.6;color:#b9c2d8}.small{font-size:13px;color:#7d88a3}</style>
</head><body><div class="card">
<h1>🛡️ BraimSec payment status</h1>
<p id="msg" class="wait">Checking your payment…</p>
<p class="small">Your API key was shown on the checkout page before payment.
Lost it? Email <code>support@braimsec.world</code> from your purchase email
and we'll rotate a new one for you.</p>
<script>
const oid = new URLSearchParams(location.search).get('order_id');
const msg = document.getElementById('msg');
if (!oid) { msg.textContent = 'Missing order id.'; }
else {
  async function poll() {
    try {
      const r = await fetch('/api/checkout/status?order_id=' + encodeURIComponent(oid));
      if (!r.ok) throw 0;
      const s = await r.json();
      if (s.pay_status === 'fulfilled' && s.subscription === 'active') {
        msg.className = 'ok';
        msg.innerHTML = 'Payment confirmed — <b>' + s.tier + ' (' + s.cycle +
          ')</b> is active until ' + (s.period_end || '').slice(0, 10) +
          '.<br>Use your API key with header <code>X-API-Key</code>.';
        return;
      }
      msg.textContent = 'Payment status: ' + s.pay_status +
        ' — this page updates automatically once the network confirms.';
    } catch (e) { msg.textContent = 'Could not reach the server — retrying…'; }
    setTimeout(poll, 8000);
  }
  poll();
}
</script></div></body></html>"""


@app.post("/api/webhooks/nowpayments")
async def nowpayments_ipn(request: Request):
    """NOWPayments Instant Payment Notification receiver.

    Public by necessity (called by NOWPayments). Security is the HMAC-SHA512
    signature in x-nowpayments-sig, verified against NOWPAYMENTS_IPN_SECRET.
    Always returns 200 on a valid signature (even for ignored events) so
    NOWPayments stops retrying; 400 only on bad signature.
    """
    secret = os.environ.get("NOWPAYMENTS_IPN_SECRET", "")
    raw = await request.body()
    sig = request.headers.get("x-nowpayments-sig")
    if not nowpay.verify_ipn_signature(raw, sig, secret):
        return JSONResponse({"ok": False, "error": "bad signature"},
                            status_code=400)
    try:
        payload = json.loads(raw.decode())
    except Exception:
        return JSONResponse({"ok": False, "error": "bad json"},
                            status_code=400)
    verdict, info = nowpay.fulfill_ipn(payload)
    return {"ok": True, "verdict": verdict,
            "detail": info if isinstance(info, str) else "fulfilled"}


@app.post("/api/webhooks/paddle")
async def paddle_webhook(request: Request):
    """Paddle Billing webhook receiver.

    Public by necessity (called by Paddle). Security is the HMAC-SHA256
    signature in the Paddle-Signature header (ts=<unix>;h1=<hex> over
    "{ts}:{raw_body}"), verified against PADDLE_WEBHOOK_SECRET with a
    300s replay window. 503 while Paddle checkout is unconfigured (so
    Paddle retries after the operator configures it); 200 on a valid
    signature otherwise (even for ignored events); 400 only on bad
    signature/JSON.
    """
    if not paddlepay.price_map():
        return JSONResponse({"ok": False, "error": "Paddle is not configured"},
                            status_code=503)
    secret = os.environ.get("PADDLE_WEBHOOK_SECRET", "")
    raw = await request.body()
    sig = request.headers.get("Paddle-Signature")
    if not paddlepay.verify_webhook_signature(raw, sig, secret):
        return JSONResponse({"ok": False, "error": "bad signature"},
                            status_code=400)
    try:
        event = json.loads(raw.decode())
    except Exception:
        return JSONResponse({"ok": False, "error": "bad json"},
                            status_code=400)
    verdict, info = paddlepay.fulfill_event(event)
    return {"ok": True, "verdict": verdict,
            "detail": info if isinstance(info, str) else "fulfilled"}


@app.post("/api/webhooks/whop")
async def whop_webhook(request: Request):
    """Whop webhook receiver (card subscriptions, auto-activation).

    Public by necessity (called by Whop). Security is the Standard
    Webhooks signature (webhook-id/-timestamp/-signature, HMAC-SHA256
    over "{id}.{ts}.{raw body}" keyed by the literal ws_ secret),
    300s replay window. 503 while WHOP_WEBHOOK_SECRET is unconfigured
    (fail closed; Whop retries ~3 days); 400 only on bad
    signature/JSON; 200 otherwise, even for ignored events.
    """
    secret = os.environ.get("WHOP_WEBHOOK_SECRET", "")
    if not secret:
        return JSONResponse({"ok": False, "error": "Whop is not configured"},
                            status_code=503)
    raw = await request.body()
    if not whoppay.verify_webhook_signature(raw, request.headers, secret):
        return JSONResponse({"ok": False, "error": "bad signature"},
                            status_code=400)
    try:
        event = json.loads(raw.decode())
    except Exception:
        return JSONResponse({"ok": False, "error": "bad json"},
                            status_code=400)
    verdict, info = whoppay.fulfill_event(event)
    return {"ok": True, "verdict": verdict,
            "detail": info if isinstance(info, str) else "fulfilled"}


# ---------------------------------------------------------------------------
# Dodo Payments card checkout (Merchant of Record). The checkout endpoint
# creates a Dodo checkout session for the mapped product; the webhook
# (/api/webhooks/dodo) attributes the subscription back via metadata.
# Deploy-time env: DODO_API_KEY, DODO_API_BASE, DODO_WEBHOOK_SECRET,
# DODO_PRODUCT_MAP (JSON product_id -> [tier, cycle]).
# ---------------------------------------------------------------------------
@app.post("/api/checkout/dodo")
@limiter.limit("10/minute")
async def dodo_checkout(request: Request):
    """Start a Dodo card checkout session for a public tier.

    Public (new customers have no API key yet); rate-limited to 10/min/IP.
    Body: {tier: starter|pro|advanced, cycle: monthly|annual, email: str}
    Returns: {checkout_url, session_id, api_key}

    Key delivery mirrors the crypto checkout: a fresh API key is
    provisioned for NEW orgs and returned once (shown before payment; it
    works on the free tier until the Dodo webhook upgrades the plan).
    Renewals reuse the existing org (same email) and get api_key=null.
    """
    pmap = dodopay.product_map()
    if not pmap or not dodopay.api_key():
        raise HTTPException(503, "Card checkout is not configured yet")
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    tier = str(body.get("tier", "")).lower()
    cycle = str(body.get("cycle", "")).lower()
    email = str(body.get("email", "")).strip()
    entry = dodopay.entry_for_tier_cycle(tier, cycle, pmap)
    if not entry:
        raise HTTPException(400, "Unknown tier/cycle")
    if "@" not in email or len(email) > 254:
        raise HTTPException(400, "A valid email is required")
    product_id, _plan = entry

    org_id = nowpay.find_org_by_email(email)
    raw_key = None
    if org_id is None:
        org_id = create_org(email)
        raw_key = provision_key(org_id, name="checkout")
    ensure_subscription(org_id)
    base = os.environ.get("PUBLIC_BASE_URL", "").rstrip("/")
    return_url = (f"{base}/checkout/success?provider=dodo"
                  if base else "https://braimsec.world/checkout/success")
    try:
        checkout_url, session_id = dodopay.create_checkout_session(
            product_id, email,
            {"org_id": org_id, "tier": tier, "cycle": cycle,
             "email": email},
            return_url)
    except RuntimeError as e:
        raise HTTPException(502, f"Dodo checkout failed: {e}")
    return {"checkout_url": checkout_url, "session_id": session_id,
            "api_key": raw_key,
            "key_note": ("Save this API key now — it is shown only once."
                         if raw_key else
                         "Use the API key from your previous checkout.")}


@app.post("/api/webhooks/dodo")
async def dodo_webhook(request: Request):
    """Dodo Payments webhook receiver.

    Public by necessity (called by Dodo). Security is the Standard
    Webhooks HMAC-SHA256 signature (webhook-id / webhook-timestamp /
    webhook-signature headers over "{id}.{ts}.{raw_body}"), verified
    against DODO_WEBHOOK_SECRET with a 300s replay window. 503 while
    Dodo checkout is unconfigured (so Dodo retries after the operator
    configures it); 200 on a valid signature otherwise (even for ignored
    events); 400 only on bad signature/JSON.
    """
    if not dodopay.product_map() or not dodopay.webhook_secret():
        return JSONResponse({"ok": False, "error": "Dodo is not configured"},
                            status_code=503)
    raw = await request.body()
    headers = {"webhook-id": request.headers.get("webhook-id"),
               "webhook-timestamp": request.headers.get("webhook-timestamp"),
               "webhook-signature":
                   request.headers.get("webhook-signature")}
    if not dodopay.verify_webhook_signature(raw, headers):
        return JSONResponse({"ok": False, "error": "bad signature"},
                            status_code=400)
    try:
        event = json.loads(raw.decode())
    except Exception:
        return JSONResponse({"ok": False, "error": "bad json"},
                            status_code=400)
    webhook_id = request.headers.get("webhook-id")
    verdict, info = dodopay.fulfill_event(event, webhook_id)
    return {"ok": True, "verdict": verdict,
            "detail": info if isinstance(info, str) else "fulfilled"}


# ---------------------------------------------------------------------------
# Customer accounts: email + password login (api/auth.py). Sessions (bss_)
# are accepted by the api_key_gate everywhere an API key works.
# ---------------------------------------------------------------------------
@app.post("/api/auth/register")
@limiter.limit("10/minute")
async def auth_register(request: Request):
    """Register a new customer account.

    Public (new customers have no credential yet); rate-limited to
    10/min/IP. Body: {email, password (10-128 chars)}. Creates an org +
    an owner user and returns a session token (shown once) that works as
    the X-API-Key header value. 409 when the email is taken.
    """
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    try:
        user, token = authmod.register_account(
            body.get("email", ""), body.get("password", ""))
    except KeyError:
        raise HTTPException(409, "Email already registered")
    except ValueError as e:
        raise HTTPException(400, str(e))
    try:
        from lifecycle_emails import send_lifecycle_email
        send_lifecycle_email(user["org_id"], user["email"], "welcome")
    except Exception:  # noqa: BLE001 - welcome mail never blocks signup
        pass
    return {"user": user, "session_token": token,
            "token_note": "Save this session token now — it is shown only "
                          "once. Send it as the X-API-Key header."}


@app.post("/api/auth/login")
@limiter.limit("10/minute")
async def auth_login(request: Request):
    """Log in with email + password.

    Public; rate-limited to 10/min/IP. Returns a session token (shown
    once). Failures answer 401 with a generic message (no account
    oracle).
    """
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    try:
        user, token = authmod.login_account(
            body.get("email", ""), body.get("password", ""))
    except KeyError:
        raise HTTPException(401, "Invalid email or password")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"user": user, "session_token": token}


@app.post("/api/auth/logout")
async def auth_logout(request: Request):
    """Revoke the calling session token. Requires a session (bss_)."""
    presented = request.headers.get("x-api-key", "")
    if not authmod.revoke_session(presented):
        raise HTTPException(400, "No active session to revoke")
    return {"ok": True}


@app.post("/api/auth/forgot")
@limiter.limit("10/minute")
async def auth_forgot(request: Request):
    """Request a password-reset email.

    Public; rate-limited to 10/min/IP. Always answers 200 (no account
    oracle): an email is dispatched only when the account exists AND
    SMTP is configured on the server.
    """
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    authmod.request_password_reset(str(body.get("email", "")))
    return {"ok": True}


@app.post("/api/auth/reset")
@limiter.limit("10/minute")
async def auth_reset(request: Request):
    """Consume a password-reset token and set the new password.

    Public; rate-limited to 10/min/IP. The token is single-use and
    expires after 1 hour; all of the user's sessions are revoked.
    Body: {token: bsr_..., new_password}.
    """
    try:
        body = await request.json()
    except Exception:
        raise HTTPException(400, "Invalid JSON body")
    if not isinstance(body, dict):
        raise HTTPException(400, "Invalid JSON body")
    try:
        authmod.reset_password(str(body.get("token", "")),
                               body.get("new_password", ""))
    except KeyError:
        raise HTTPException(400, "Invalid or expired reset token")
    except ValueError as e:
        raise HTTPException(400, str(e))
    return {"ok": True}


@app.get("/api/me")
def api_me(request: Request):
    """Who am I: for session callers the user profile, for API-key
    callers the credential type + org."""
    require_org_scope(request)
    user_id = getattr(request.state, "user_id", None)
    if user_id:
        return {"type": "user", "user_id": user_id,
                "email": getattr(request.state, "user_email", None),
                "org_id": request.state.org_id,
                "role": request.state.role}
    return {"type": "api_key", "org_id": request.state.org_id,
            "role": request.state.role,
            "key_id": getattr(request.state, "key_id", None)}


@app.get("/api/subscription")
def api_subscription(request: Request):
    """The caller's org subscription: plan, status, period, quotas in force."""
    require_org_scope(request)
    sub = get_subscription(request.state.org_id)
    plan = effective_plan(request.state.org_id)
    card_live = bool(paddlepay.price_map()
                     and os.environ.get("PADDLE_WEBHOOK_SECRET"))
    return {
        "plan_id": sub["plan_id"],
        "plan_name": sub["plan_name"],
        "status": sub["status"],
        "current_period_start": sub["current_period_start"],
        "current_period_end": sub["current_period_end"],
        "renewal_date": (sub["current_period_end"]
                         if sub["status"] in ("active", "trialing",
                                              "past_due") else None),
        "access_until": sub["current_period_end"],
        "trial_ends_at": sub["trial_ends_at"],
        "trial_days_remaining": trial_days_remaining(sub),
        "canceled_at": sub.get("canceled_at"),
        "can_resume": bool(sub["status"] == "canceled"
                           and sub["current_period_end"]
                           and sub["current_period_end"]
                           > datetime.now(timezone.utc).isoformat()),
        "payment_provider": sub.get("payment_provider"),
        "payment_methods": {
            "whish": {"available": True, "number": "+96176084582",
                      "note": "Lebanon: pay by Whish, send the "
                              "screenshot on WhatsApp; activation is "
                              "manual after verification."},
            "card": {"available": card_live,
                     "status": "live" if card_live
                     else "verification_pending",
                     "note": "Card checkout via Paddle is under "
                             "verification; no date promised."
                     if not card_live else "Card checkout via Paddle."},
        },
        "quotas": {
            "scans": plan["scan_quota"],
            "ai_reviews": plan["ai_review_quota"],
        },
        "limits": {
            "max_projects": plan["max_projects"],
            "max_seats": plan["max_seats"],
        },
        "features": plan["features"],
    }


@app.post("/api/subscription/cancel")
@limiter.limit("10/minute")
async def api_cancel_subscription(request: Request):
    """Instant self-service cancel (owner role, org scope).

    No further charge is possible: card checkout is not live and the
    trial never took a card. Access keeps working until the end of
    the current period/trial, then the org falls back to free quotas;
    data is kept. Deleting everything is DELETE /api/account.
    """
    require_org_scope(request)
    require_role(request, "owner")
    org_id = request.state.org_id
    if org_id == OWNER_ORG_ID:
        raise HTTPException(403, "The owner organization cannot cancel")
    sub = get_subscription(org_id)
    if sub["status"] == "canceled":
        return {"ok": True, "status": "canceled",
                "access_until": sub["current_period_end"],
                "note": "Already canceled; nothing more to do."}
    cancel_subscription(org_id)
    _audit(request, "subscription.cancelled", "subscription", org_id, {})
    try:
        from database import get_db as _gdb
        from lifecycle_emails import send_lifecycle_email
        _db = _gdb()
        try:
            _row = _db.execute(
                "SELECT email FROM users WHERE org_id=? AND role='owner'"
                " LIMIT 1", (org_id,)).fetchone()
        finally:
            _db.close()
        if _row:
            send_lifecycle_email(org_id, _row["email"], "cancelled")
    except Exception:  # noqa: BLE001 - confirmation mail never blocks cancel
        pass
    sub = get_subscription(org_id)
    return {"ok": True, "status": "canceled",
            "access_until": sub["current_period_end"],
            "note": "Canceled instantly. No card was charged. Access "
                    "continues until access_until, then free quotas "
                    "apply and your data is kept."}


@app.post("/api/subscription/resume")
@limiter.limit("10/minute")
async def api_resume_subscription(request: Request):
    """Undo an instant cancel while the period is still running."""
    require_org_scope(request)
    require_role(request, "owner")
    try:
        restored = resume_subscription(request.state.org_id)
    except ValueError as e:
        raise HTTPException(409, str(e))
    _audit(request, "subscription.resumed", "subscription",
           request.state.org_id, {"status": restored})
    sub = get_subscription(request.state.org_id)
    return {"ok": True, "status": restored,
            "access_until": sub["current_period_end"]}


@app.post("/api/subscription/change")
@limiter.limit("10/minute")
async def api_change_subscription(request: Request):
    """Request a plan change with honest payment instructions.

    The plan does NOT change here: card checkout is under Paddle
    verification and Whish activation is manual after the transfer
    is verified. This returns exactly what to pay and where, and
    records the request in the audit log.
    """
    require_org_scope(request)
    require_role(request, "owner")
    try:
        body = await request.json()
    except Exception:
        body = {}
    tier = str((body or {}).get("tier", "")).lower()
    cycle = str((body or {}).get("cycle", "monthly")).lower()
    entry = invoicesmod.PUBLIC_TIERS.get((tier, cycle))
    if not entry:
        raise HTTPException(
            400, "tier must be starter/pro/advanced and cycle "
                 "monthly/annual")
    cents, plan_id = entry
    sub = get_subscription(request.state.org_id)
    _audit(request, "subscription.change_requested", "subscription",
           request.state.org_id,
           {"tier": tier, "cycle": cycle, "from_plan": sub["plan_id"]})
    card_live = bool(paddlepay.price_map()
                     and os.environ.get("PADDLE_WEBHOOK_SECRET"))
    return {
        "ok": True,
        "changed": False,
        "current_plan": sub["plan_id"],
        "requested": {"tier": tier, "cycle": cycle, "plan_id": plan_id,
                      "amount_usd": cents / 100},
        "payment": {
            "whish": {"available": True, "number": "+96176084582",
                      "amount_usd": cents / 100,
                      "whatsapp": "https://wa.me/96176084582?text="
                      + urllib.parse.quote(
                          f"Hi BraimSec! I'd like to switch to "
                          f"{tier} ({cycle}), ${cents // 100}. "
                          f"Here is my Whish screenshot.")},
            "card": {"available": card_live,
                     "status": "live" if card_live
                     else "verification_pending"},
        },
        "note": "Your plan changes only after payment is confirmed. "
                "In Lebanon, pay by Whish and send the screenshot; "
                "activation and your invoice follow verification. "
                "Card checkout is under Paddle verification.",
    }


def _require_billing_read(request: Request):
    """Invoices are billing documents: owner role only.

    The main-dashboard password session (actor "dashboard", read-only
    for the owner org) keeps read access so the owner can view
    invoices from the dashboard without an API key; team members,
    viewers and admins cannot.
    """
    require_org_scope(request)
    if getattr(request.state, "actor", "") == "dashboard":
        return
    require_role(request, "owner")


@app.get("/api/invoices")
def api_invoices(request: Request):
    """The org's paid invoices/receipts (confirmed payments only)."""
    _require_billing_read(request)
    return {"invoices": invoicesmod.list_invoices(request.state.org_id)}


@app.get("/api/invoices/{invoice_id}/download")
def api_invoice_download(request: Request, invoice_id: str):
    """Download one invoice as printable HTML (org-scoped)."""
    _require_billing_read(request)
    inv = invoicesmod.get_invoice(request.state.org_id, invoice_id)
    if not inv:
        raise HTTPException(404, "Invoice not found")
    org_name = ""
    try:
        db = get_db()
        try:
            row = db.execute("SELECT name FROM organizations WHERE id=?",
                             (request.state.org_id,)).fetchone()
            org_name = row["name"] if row else ""
        finally:
            db.close()
    except Exception:  # noqa: BLE001 - receipt still renders without name
        org_name = ""
    return Response(
        content=invoicesmod.render_invoice_html(inv, org_name),
        media_type="text/html",
        headers={"Content-Disposition":
                 f'attachment; filename="{inv["number"]}.html"'})


@app.post("/api/admin/whish-activate")
@limiter.limit("30/minute")
async def api_whish_activate(request: Request):
    """Owner-only: activate a verified Whish payment + issue invoice.

    Body: {org_id, tier, cycle, ref}. Idempotent on ref: replaying
    the same transfer reference returns the same invoice and does
    not extend the period twice.
    """
    require_org_scope(request)
    require_role(request, "owner")
    if request.state.org_id != OWNER_ORG_ID:
        raise HTTPException(403, "Owner organization only")
    try:
        body = await request.json()
    except Exception:
        body = {}
    org_id = str((body or {}).get("org_id", ""))
    tier = str((body or {}).get("tier", "")).lower()
    cycle = str((body or {}).get("cycle", "monthly")).lower()
    ref = str((body or {}).get("ref", "")).strip() or None
    entry = invoicesmod.PUBLIC_TIERS.get((tier, cycle))
    if not org_id or not entry:
        raise HTTPException(400, "org_id, tier and cycle are required")
    cents, plan_id = entry
    if ref:
        existing = [i for i in invoicesmod.list_invoices(org_id)
                    if i.get("external_ref") == ref]
        if existing:
            return {"ok": True, "duplicate": True,
                    "invoice": existing[0]}
    from datetime import timedelta as _td
    days = 365 if cycle == "annual" else 30
    period_end = (datetime.now(timezone.utc)
                  + _td(days=days)).isoformat()
    try:
        set_subscription_plan(org_id, plan_id, "active",
                              provider="whish", period_end=period_end)
        inv = invoicesmod.issue_invoice(
            org_id, tier, cycle, "whish", external_ref=ref,
            period_start=datetime.now(timezone.utc).isoformat(),
            period_end=period_end)
    except KeyError as e:
        raise HTTPException(404, str(e))
    _audit(request, "subscription.whish_activated", "subscription",
           org_id, {"tier": tier, "cycle": cycle,
                    "invoice": inv["number"]})
    return {"ok": True, "duplicate": False, "invoice": inv,
            "access_until": period_end}


@app.delete("/api/account")
@limiter.limit("5/minute")
async def api_delete_account(request: Request):
    """Permanently delete the caller's org and all its data.

    Owner role + org scope + JSON body {"confirm": "DELETE"}.
    Irreversible: users, sessions, keys, scans, findings, projects,
    subscription and trial leads under the account email are removed
    from the live database immediately. Encrypted backups rotate out
    within their 7-copy retention. The owner org is refused.
    """
    require_org_scope(request)
    require_role(request, "owner")
    org_id = request.state.org_id
    if org_id == OWNER_ORG_ID:
        raise HTTPException(403, "The owner organization cannot be deleted")
    try:
        body = await request.json()
    except Exception:
        body = {}
    if not isinstance(body, dict) or body.get("confirm") != "DELETE":
        raise HTTPException(
            400, 'Send {"confirm": "DELETE"} to permanently delete '
                 'your account and all its data')
    try:
        counts = delete_org_data(org_id)
    except KeyError:
        raise HTTPException(404, "Organization not found")
    return {"ok": True, "deleted": counts,
            "note": "Account and data deleted from the live database. "
                    "Encrypted backups age out within 7 daily copies."}


@app.get("/api/usage")
def api_usage(request: Request):
    """Current month's consumption vs quota. Quotas never roll over."""
    require_org_scope(request)
    org_id = request.state.org_id
    out = {}
    for kind, label in (("scan", "scans"), ("ai_review", "ai_reviews")):
        allowed, used, quota = quota_check(org_id, kind, 1)
        out[label] = {"used": used, "quota": quota,
                      "remaining": (quota - used) if quota >= 0 else -1,
                      "unlimited": quota < 0}
    return out


# ---------------------------------------------------------------------------
# API documentation: OpenAPI 3.1 document + human-readable reference page.
# The spec is generated from the live routes (api/openapi.py) and fails
# closed when a route lacks a docs entry — it cannot go stale.
# ---------------------------------------------------------------------------

@app.get("/api/openapi.json")
@limiter.limit("60/minute")
def api_openapi_json(request: Request):
    """Public OpenAPI 3.1 document (see api/openapi.py)."""
    from openapi import OpenAPIError, spec_to_json  # noqa: E402
    try:
        body = spec_to_json(app)
    except OpenAPIError as e:
        return JSONResponse({"detail": f"docs out of sync: {e}"},
                            status_code=500)
    return Response(content=body, media_type="application/json")


@app.get("/docs", response_class=HTMLResponse)
@limiter.limit("600/minute")
def api_docs_page(request: Request):
    """Human-readable API reference (self-contained, no CDN)."""
    from openapi import docs_page_html  # noqa: E402
    return docs_page_html()


# Dashboard (served after API routes so /api/* matches first)
DASHBOARD_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "dashboard")
if os.path.isdir(DASHBOARD_DIR):
    app.mount("/", StaticFiles(directory=DASHBOARD_DIR, html=True), name="dashboard")


if __name__ == "__main__":
    import uvicorn

    # Local-only by default. Set BRAIMSEC_HOST=0.0.0.0 explicitly to expose —
    # and only behind proper auth/TLS.
    host = os.environ.get("BRAIMSEC_HOST", "127.0.0.1")
    port = int(os.environ.get("BRAIMSEC_PORT", "8000"))
    if host == "0.0.0.0":
        print("[braimsec] WARNING: listening on 0.0.0.0 — expose only behind auth/TLS.")
    uvicorn.run(app, host=host, port=port)
