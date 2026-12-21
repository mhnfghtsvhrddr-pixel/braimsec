"""Tests for encryption-at-rest of the scan completion-webhook secret.

``scans.webhook_secret`` historically held the raw HMAC signing secret
in plaintext. It is now stored Fernet-encrypted with an ``enc:v1:``
prefix (same scheme/key as the VCS ``*_enc`` columns, via
``secret_crypto``); legacy plaintext rows keep delivering and are
migrated by ``database.init_db``.

- encrypt/decrypt roundtrip, prefix, legacy passthrough
- tampered ciphertext and wrong master key fail closed
- POST /api/scans returns the raw secret once, DB holds ciphertext
- delivery signs with the raw secret (encrypted and legacy rows)
- tampered stored secret -> webhook not sent at all
- init_db migrates legacy plaintext rows, idempotently
"""
import hashlib
import hmac
import json
import os
import sys
import tempfile

import pytest

# New test module: setdefault only (test_async_queue.py pins these first in
# the unified run — see AGENTS.md).
_tmp = tempfile.mkdtemp(prefix="braimsec-test-whenc-")
os.environ.setdefault("BRAIMSEC_DB", os.path.join(_tmp, "test.db"))
os.environ.setdefault("BRAIMSEC_API_KEY", "test-whenc-master-key")
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from fastapi.testclient import TestClient  # noqa: E402

import main  # noqa: E402
import secret_crypto  # noqa: E402
import tasks  # noqa: E402
from billing import ensure_owner_org, seed_plans  # noqa: E402
from database import get_db, init_db  # noqa: E402

init_db()
seed_plans()
ensure_owner_org()

HEADERS = {"x-api-key": os.environ["BRAIMSEC_API_KEY"]}


@pytest.fixture(autouse=True)
def _fresh_limiter():
    main.limiter._storage.reset()
    yield
    main.limiter._storage.reset()


@pytest.fixture()
def scan_rows():
    """Track scan ids inserted by a test; delete them afterwards."""
    ids = []
    yield ids
    db = get_db()
    try:
        for sid in ids:
            db.execute("DELETE FROM findings WHERE scan_id=?", (sid,))
            db.execute("DELETE FROM scans WHERE id=?", (sid,))
        db.commit()
    finally:
        db.close()


def _insert_scan(stored_secret, status="done"):
    scan_id = "whenc_" + os.urandom(4).hex()
    db = get_db()
    try:
        db.execute(
            "INSERT INTO scans (id, org_id, target_name, status, created_at,"
            " webhook_url, webhook_secret) VALUES (?,?,?,?,?,?,?)",
            (scan_id, "owner", "t", status, "2026-01-01T00:00:00+00:00",
             "https://hooks.example.test/x", stored_secret))
        db.commit()
    finally:
        db.close()
    return scan_id


def _stored_secret(scan_id):
    db = get_db()
    try:
        row = db.execute(
            "SELECT webhook_secret FROM scans WHERE id=?",
            (scan_id,)).fetchone()
        return row["webhook_secret"] if row else None
    finally:
        db.close()


# ---------------------------------------------------------------------------
# secret_crypto helpers
# ---------------------------------------------------------------------------

def test_encrypt_at_rest_roundtrip_and_prefix():
    raw = "a" * 32
    stored = secret_crypto.encrypt_at_rest(raw)
    assert stored.startswith(secret_crypto.ENC_PREFIX)
    assert raw not in stored
    assert secret_crypto.is_encrypted_at_rest(stored)
    assert secret_crypto.decrypt_at_rest(stored) == raw


def test_decrypt_at_rest_legacy_plaintext_passthrough():
    assert secret_crypto.decrypt_at_rest("legacy-plain") == "legacy-plain"
    assert not secret_crypto.is_encrypted_at_rest("legacy-plain")
    assert not secret_crypto.is_encrypted_at_rest(None)
    assert not secret_crypto.is_encrypted_at_rest("")


def test_decrypt_at_rest_tampered_ciphertext_raises():
    stored = secret_crypto.encrypt_at_rest("b" * 32)
    tampered = stored[:-4] + ("AAAA" if not stored.endswith("AAAA")
                               else "BBBB")
    with pytest.raises(Exception):
        secret_crypto.decrypt_at_rest(tampered)


def test_decrypt_at_rest_wrong_master_key_raises(monkeypatch):
    stored = secret_crypto.encrypt_at_rest("c" * 32)
    monkeypatch.setenv("BRAIMSEC_API_KEY", "a-different-master-key")
    with pytest.raises(Exception):
        secret_crypto.decrypt_at_rest(stored)


def test_vcs_encrypt_secret_unchanged_scheme():
    # The *_enc columns use the bare token; moving the implementation
    # to secret_crypto must not change key derivation.
    import vcs
    token = vcs.encrypt_secret("hello")
    assert secret_crypto.decrypt_secret(token) == "hello"
    assert vcs.decrypt_secret(secret_crypto.encrypt_secret("hello")) == "hello"


# ---------------------------------------------------------------------------
# Creation: raw returned once, ciphertext stored
# ---------------------------------------------------------------------------

def test_create_scan_stores_ciphertext_returns_raw_once(scan_rows):
    from pathlib import Path
    target = Path(main.SCAN_ROOT) / "pytest-whenc"
    target.mkdir(parents=True, exist_ok=True)
    (target / "a.py").write_text("x = 1\n")
    with TestClient(main.app) as c:
        r = c.post("/api/scans", headers=HEADERS,
                   data={"permission_confirmed": "true", "target_path": str(target),
                         "webhook_url": "https://hooks.example.test/x"})
        assert r.status_code == 200, r.text
        body = r.json()
        scan_rows.append(body["scan_id"])
        raw = body["webhook_secret"]
        assert raw and len(raw) == 32
        stored = _stored_secret(body["scan_id"])
        assert stored.startswith(secret_crypto.ENC_PREFIX)
        assert raw not in stored
        assert secret_crypto.decrypt_at_rest(stored) == raw
        # Never returned again by list/status.
        lst = c.get("/api/scans", headers=HEADERS)
        assert raw not in lst.text and stored not in lst.text
        st = c.get(f"/api/scans/{body['scan_id']}", headers=HEADERS)
        assert raw not in st.text and stored not in st.text


# ---------------------------------------------------------------------------
# Delivery: signing unchanged, fail closed on tamper
# ---------------------------------------------------------------------------

def _capture_delivery(monkeypatch, scan_id):
    captured = {}

    def fake_post(url, body, headers, timeout):
        captured["url"] = url
        captured["body"] = body
        captured["headers"] = headers
        return 200

    monkeypatch.setattr(tasks, "safe_webhook_post", fake_post)
    tasks._deliver_webhook(scan_id)
    return captured


def test_delivery_signs_with_raw_secret_from_ciphertext(monkeypatch,
                                                         scan_rows):
    raw = "d" * 32
    scan_id = _insert_scan(secret_crypto.encrypt_at_rest(raw))
    scan_rows.append(scan_id)
    captured = _capture_delivery(monkeypatch, scan_id)
    expected = hmac.new(raw.encode(), captured["body"],
                        hashlib.sha256).hexdigest()
    assert captured["headers"]["X-BraimSec-Signature"] == f"sha256={expected}"
    assert json.loads(captured["body"])["event"] == "scan.completed"


def test_delivery_legacy_plaintext_row_still_signs(monkeypatch, scan_rows):
    raw = "e" * 32
    scan_id = _insert_scan(raw)  # pre-encryption row
    scan_rows.append(scan_id)
    captured = _capture_delivery(monkeypatch, scan_id)
    expected = hmac.new(raw.encode(), captured["body"],
                        hashlib.sha256).hexdigest()
    assert captured["headers"]["X-BraimSec-Signature"] == f"sha256={expected}"


def test_delivery_tampered_secret_fails_closed(monkeypatch, scan_rows):
    stored = secret_crypto.encrypt_at_rest("f" * 32)
    tampered = stored[:-4] + ("AAAA" if not stored.endswith("AAAA")
                               else "BBBB")
    scan_id = _insert_scan(tampered)
    scan_rows.append(scan_id)
    captured = _capture_delivery(monkeypatch, scan_id)
    assert captured == {}, "tampered secret must not send anything"


def test_delivery_missing_secret_fails_closed(monkeypatch, scan_rows):
    scan_id = _insert_scan(None)
    scan_rows.append(scan_id)
    captured = _capture_delivery(monkeypatch, scan_id)
    assert captured == {}


# ---------------------------------------------------------------------------
# Migration
# ---------------------------------------------------------------------------

def test_init_db_migrates_legacy_plaintext_idempotently(scan_rows):
    raw = "0123456789abcdef" * 2
    scan_id = _insert_scan(raw)
    scan_rows.append(scan_id)
    init_db()
    stored = _stored_secret(scan_id)
    assert stored.startswith(secret_crypto.ENC_PREFIX)
    assert raw not in stored
    assert secret_crypto.decrypt_at_rest(stored) == raw
    init_db()  # second boot: no double-encryption
    assert _stored_secret(scan_id) == stored
