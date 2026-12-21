"""Fernet encryption-at-rest for stored secrets.

Single scheme shared by every secret BraimSec persists for later use:
VCS webhook secrets/tokens (``vcs.py``), alert-channel webhook URLs
(``slack_alerts.py`` / ``teams_alerts.py``), per-org alert signing
secrets (``webhook_signing.py``) and per-scan completion-webhook
signing secrets (``scans.webhook_secret``).

The Fernet key is derived from ``BRAIMSEC_API_KEY`` with PBKDF2; the
salt is part of the format and must never change, or every stored
ciphertext becomes undecryptable.

Two storage shapes exist:

* Bare Fernet token — used by the ``*_enc`` columns, which are
  encrypted by construction.
* ``enc:v1:``-prefixed token — used by ``scans.webhook_secret``, a
  column that historically held the raw secret. The prefix lets the
  reader distinguish ciphertext from a legacy plaintext row (which is
  migrated to the prefixed form by ``database.init_db``).
"""
import base64
import hashlib
import os

ENC_PREFIX = "enc:v1:"


def _fernet():
    """Fernet instance keyed off BRAIMSEC_API_KEY (stable per deployment)."""
    from cryptography.fernet import Fernet
    master = os.environ.get("BRAIMSEC_API_KEY", "")
    if not master:
        raise RuntimeError("BRAIMSEC_API_KEY is required for webhook "
                           "secret encryption")
    dk = hashlib.pbkdf2_hmac("sha256", master.encode("utf-8"),
                             b"braimsec-vcs-webhook-enc-v1", 200_000, 32)
    return Fernet(base64.urlsafe_b64encode(dk))


def encrypt_secret(raw: str) -> str:
    return _fernet().encrypt(raw.encode("utf-8")).decode("ascii")


def decrypt_secret(enc: str) -> str:
    return _fernet().decrypt(enc.encode("ascii")).decode("utf-8")


def encrypt_at_rest(raw: str) -> str:
    """Encrypt for a column that may still hold legacy plaintext."""
    return ENC_PREFIX + encrypt_secret(raw)


def is_encrypted_at_rest(stored: str | None) -> bool:
    return bool(stored) and stored.startswith(ENC_PREFIX)


def decrypt_at_rest(stored: str) -> str:
    """Recover the raw secret from its stored form.

    Legacy plaintext rows (pre-encryption) pass through unchanged so
    in-flight scans keep delivering until the startup migration
    rewrites them. A prefixed value that fails to decrypt (tampered
    or wrong master key) raises — callers must fail closed rather
    than sign with garbage.
    """
    if is_encrypted_at_rest(stored):
        return decrypt_secret(stored[len(ENC_PREFIX):])
    return stored
