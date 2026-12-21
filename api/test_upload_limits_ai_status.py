"""Declared upload limits + honest AI status (development plan items 1+7).

- GET /api/upload-limits returns exactly the constants the scan handler
  enforces, and requires authentication.
- Oversized / non-ZIP uploads are rejected by the server.
- Dashboard + trial pages declare the limits in Arabic and English and
  the dashboard validates type/size client-side before uploading.
- GET /api/ai/status reports configured/unconfigured truthfully and
  never leaks key material.
"""
import io
import os
import sys
import tempfile
import zipfile

import pytest

_tmp = tempfile.mkdtemp(prefix="braimsec-test-uploadlimits-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-uploadlimits-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
from billing import ensure_owner_org, seed_plans  # noqa: E402
from database import init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()
client = TestClient(main.app)
HEADERS = {"X-API-Key": main.API_KEY}


@pytest.fixture(autouse=True)
def _reset_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


def test_upload_limits_requires_auth_and_matches_constants():
    assert client.get("/api/upload-limits").status_code == 401
    r = client.get("/api/upload-limits", headers=HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["accepted_types"] == [".zip"]
    assert body["max_compressed_bytes"] == main.MAX_ZIP_BYTES
    assert body["max_uncompressed_bytes"] == main.MAX_ZIP_UNCOMPRESSED_BYTES
    assert body["max_entries"] == main.MAX_ZIP_MEMBERS
    assert body["max_member_bytes"] == main.MAX_ZIP_MEMBER_BYTES
    assert body["max_compression_ratio"] == main.MAX_ZIP_COMPRESSION_RATIO
    assert "deleted" in body["isolation"]


def _zip_bytes(payload=b"print('hi')\n"):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("app.py", payload)
    return buf.getvalue()


def test_oversized_zip_rejected_413(monkeypatch):
    monkeypatch.setattr(main, "MAX_ZIP_BYTES", 10)
    monkeypatch.setattr(main, "enqueue_scan",
                        lambda *a, **k: pytest.fail("must not enqueue"))
    r = client.post("/api/scans", headers=HEADERS,
                    data={"permission_confirmed": "true"}, files={"file": ("big.zip", _zip_bytes(),
                                    "application/zip")})
    assert r.status_code == 413, r.text


def test_non_zip_rejected_400(monkeypatch):
    monkeypatch.setattr(main, "enqueue_scan",
                        lambda *a, **k: pytest.fail("must not enqueue"))
    r = client.post("/api/scans", headers=HEADERS,
                    data={"permission_confirmed": "true"}, files={"file": ("evil.tar", b"not a zip",
                                    "application/x-tar")})
    assert r.status_code == 400, r.text


def test_dashboard_and_trial_declare_limits_bilingually():
    dash = client.get("/").text
    assert "scanm.zip_limits" in dash
    assert "50 MB" in dash and "500 MB" in dash
    assert "validateZipFile" in dash
    assert "scanm.zip_big" in dash and "scanm.zip_type" in dash
    trial = client.get("/trial").text
    assert "50" in trial and "500" in trial and "10,000" in trial
    assert "رفع ZIP" in trial and "ZIP upload" in trial


def test_ai_status_unconfigured_is_honest(monkeypatch):
    monkeypatch.delenv("BRAIMSEC_GROQ_API_KEY", raising=False)
    monkeypatch.delenv("AI_API_KEY", raising=False)
    monkeypatch.delenv("AI_API_URL", raising=False)
    assert client.get("/api/ai/status").status_code == 401
    r = client.get("/api/ai/status", headers=HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["configured"] is False
    assert body["provider"] == "none"
    assert body["fix_suggestions"] is False
    assert body["generic_guidance"] is True
    assert body["rescan_available"] is True


def test_ai_status_configured_never_leaks_key(monkeypatch):
    monkeypatch.setenv("BRAIMSEC_GROQ_API_KEY", "test-only-fake-key-value")
    r = client.get("/api/ai/status", headers=HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["configured"] is True
    assert body["provider"] == "groq"
    assert body["fix_suggestions"] is True
    assert "test-only-fake-key-value" not in r.text


def test_ai_status_cloudflare_never_leaks_token_or_account(monkeypatch):
    monkeypatch.delenv("BRAIMSEC_GROQ_API_KEY", raising=False)
    monkeypatch.setenv(
        "AI_API_URL",
        "https://api.cloudflare.com/client/v4/accounts/"
        "test-account-id/ai/v1")
    monkeypatch.setenv("AI_API_KEY", "test-only-cloudflare-token")
    monkeypatch.setenv("AI_MODEL", "@cf/openai/gpt-oss-120b")
    r = client.get("/api/ai/status", headers=HEADERS)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["configured"] is True
    assert body["provider"] == "cloudflare-workers-ai"
    assert body["fix_suggestions"] is True
    assert "test-only-cloudflare-token" not in r.text
    assert "test-account-id" not in r.text
