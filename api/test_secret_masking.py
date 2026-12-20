"""Tests for secret masking + structured dependency detail.

- secret_mask.mask_secrets: private-key blocks, provider token
  shapes (AWS/GitHub/Groq/OpenAI/Slack/JWT), Bearer, assignments
  (quoted/unquoted/JSON/YAML/header/env), URL credentials; long
  values keep first-4/last-2, short values become bullets; bare
  variable names, value references and context-free hashes stay.
- secret_mask.mask_finding: only the report text fields, no mutation.
- finding_detail.enrich_finding: masking always runs before
  cause/fix derivation; ``secret`` block for gitleaks / secret-shaped
  / actually-masked findings; ``dependency`` structured parse for
  OSV messages, None on parse failure or other tools.

All secret-looking values here are clearly fake (FAKE...) and the
provider-shaped ones are built by concatenation so this file holds
no literal credential pattern.  Pure modules: no DB, no env pinning
(and per AGENTS.md a new test module must not hard-set
BRAIMSEC_DB/BRAIMSEC_API_KEY anyway).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import finding_detail  # noqa: E402
import secret_mask  # noqa: E402
from secret_mask import mask_finding, mask_secrets  # noqa: E402

FAKE = "FAKE"


# ---------------------------------------------------------------------------
# mask_secrets: assignments
# ---------------------------------------------------------------------------

def test_assignment_quoted_long_keeps_first4_last2():
    text = 'api_key = "FAKE-api-key-value-123456"'
    assert mask_secrets(text) == 'api_key = "FAKE•••56"'


def test_assignment_short_value_becomes_bullets():
    assert mask_secrets("password='fake99'") == "password='•••'"
    assert mask_secrets('token = "abc123"') == 'token = "•••"'


def test_assignment_unquoted_and_yaml_and_env():
    out = mask_secrets("client_secret=FAKEsecretvalue123456 next=1")
    assert "FAKEsecretvalue123456" not in out
    assert out.endswith("next=1") and "•••" in out
    out = mask_secrets("token: FAKEtokenvalue123456")
    assert "FAKEtokenvalue123456" not in out and "•••" in out
    out = mask_secrets(
        "export AWS_SECRET_ACCESS_KEY=FAKEawssecretvalue123456")
    assert "FAKEawssecretvalue123456" not in out and "•••" in out
    out = mask_secrets("PASSWORD=hunter_fake_2")
    assert "hunter_fake_2" not in out and "•••" in out


def test_assignment_json_camel_header_and_query():
    out = mask_secrets(
        '{"password": "FAKE-json-password-123",'
        ' "apiKey": "FAKE-camel-key-123456"}')
    assert "FAKE-json-password-123" not in out
    assert "FAKE-camel-key-123456" not in out
    out = mask_secrets("X-Api-Key: FAKEheaderkeyvalue1234")
    assert "FAKEheaderkeyvalue1234" not in out and "•••" in out
    out = mask_secrets(
        "https://example.com/cb"
        "?access_token=FAKEquerytoken123456&next=/home")
    assert "FAKEquerytoken123456" not in out
    assert out.endswith("&next=/home")


def test_assignment_after_plain_word_still_masked():
    # "note: api_key=..." must not be swallowed as one non-secret
    # assignment that hides the inner secret one.
    out = mask_secrets("note: api_key=FAKEvalue123456789 end")
    assert "FAKEvalue123456789" not in out and "•••" in out


def test_assignment_private_key_and_passphrase():
    out = mask_secrets(
        'private_key = "FAKE-private-key-value-123"')
    assert "FAKE-private-key-value-123" not in out
    out = mask_secrets('secret = "FAKE secret passphrase 123"')
    assert "passphrase" not in out and "•••" in out


# ---------------------------------------------------------------------------
# mask_secrets: provider shapes, Bearer, URL, private-key blocks
# ---------------------------------------------------------------------------

def _fake_tokens():
    return [
        "AKIA" + FAKE * 4,                       # AWS access key id
        "ghp_" + FAKE * 9,                       # GitHub classic PAT
        "github_pat_" + FAKE * 8,                # GitHub fine-grained
        "gsk_" + FAKE * 8,                       # Groq
        "sk-" + FAKE * 8,                        # OpenAI
        "sk-proj-" + FAKE * 8,                   # OpenAI project key
        "xoxb-" + "1234567890-" + FAKE * 3,      # Slack bot token
        "eyJ" + FAKE * 4 + "." + FAKE * 5 + "." + FAKE * 5,  # JWT
    ]


def test_known_token_shapes_masked_first4_last2():
    for token in _fake_tokens():
        out = mask_secrets(f"leaked {token} in log")
        assert token not in out, token[:4]
        assert out == f"leaked {token[:4]}•••{token[-2:]} in log"


def test_bearer_and_url_credentials():
    token = "FAKEbearertoken123456789"
    out = mask_secrets(f"Authorization: Bearer {token}.")
    assert token not in out and "Bearer " in out and "•••" in out
    out = mask_secrets(
        "postgres://fakeuser:FAKEpassword123@db.example.com:5432/app")
    assert "FAKEpassword123" not in out
    assert out == ("postgres://fakeuser:FAKE•••23"
                   "@db.example.com:5432/app")


def test_private_key_block_body_removed_markers_kept():
    header = "-----BEGIN " + "PRIVATE KEY-----"
    footer = "-----END " + "PRIVATE KEY-----"
    block = f"{header}\n{FAKE * 6}\n{FAKE * 5}\n{footer}"
    out = mask_secrets(f"key:\n{block}\nafter")
    assert FAKE * 5 not in out
    assert header in out and footer in out and "•••" in out
    assert out.endswith("after")


def test_private_key_truncated_block_masked():
    header = "-----BEGIN " + "RSA PRIVATE KEY-----"
    out = mask_secrets(f"{header}\n{FAKE * 6}\n{FAKE * 6}")
    assert FAKE * 6 not in out and header in out


# ---------------------------------------------------------------------------
# mask_secrets: what must NOT be masked
# ---------------------------------------------------------------------------

def test_bare_names_references_and_placeholders_kept():
    kept = [
        'x = os.environ["API_KEY"]',
        'api_key = os.environ.get("API_KEY")',
        "api_key = settings.api_key",
        "password = user_input",
        "token_count=5 password_length=12",
        'password = "changeme"',
        'token = "${API_TOKEN}"',
        "the password policy requires rotation every 90 days",
    ]
    for text in kept:
        assert mask_secrets(text) == text, text


def test_context_free_hashes_kept():
    text = ("commit 0123456789abcdef0123456789abcdef01234567 "
            "sha256 abcdef0123456789abcdef0123456789"
            "abcdef0123456789abcdef0123456789")
    assert mask_secrets(text) == text


def test_contextual_prose_mentions_masked_ordinary_prose_kept():
    fake = "FAKE-prose-value-123456"
    for text in (f"the hardcoded key {fake} is in source",
                 f"password is {fake}",
                 f"the token {fake} was committed"):
        out = mask_secrets(text)
        assert fake not in out and "•••" in out, text
    kept = "the token is expired and secret management is required"
    assert mask_secrets(kept) == kept


def test_non_string_and_empty_passthrough():
    assert mask_secrets(None) is None
    assert mask_secrets("") == ""
    assert mask_secrets(42) == 42


# ---------------------------------------------------------------------------
# mask_finding
# ---------------------------------------------------------------------------

def test_mask_finding_fields_and_no_mutation():
    fake = "FAKE-field-value-123456"
    row = {
        "tool": "semgrep", "rule_id": "r-x", "severity": "error",
        "message": f"api_key = {fake}",
        "ai_explanation": f"the hardcoded key {fake} is in source",
        "ai_fix": f"remove the token {fake}",
        "fix_explanation": f"rotates the secret {fake}",
        "fix_caveats": f"old secret {fake} stays in history",
        "fix_diff": f'-api_key = "{fake}"\n+api_key = env()',
        "file": "a.py", "line": 3, "fix_confidence": 0.9,
        "ai_verdict": None,
    }
    out = mask_finding(row)
    for field in secret_mask.MASKED_FIELDS:
        assert fake not in out[field], field
        assert fake in row[field], field  # original untouched
    assert out["file"] == "a.py" and out["line"] == 3
    assert out["fix_confidence"] == 0.9 and out["ai_verdict"] is None


# ---------------------------------------------------------------------------
# enrich_finding: secret block
# ---------------------------------------------------------------------------

def _row(**kw):
    row = {"tool": "semgrep", "rule_id": "r-x", "severity": "error",
           "message": "plain finding", "file": "a.py", "line": 10,
           "col": 1}
    row.update(kw)
    return row


def test_enrich_masks_before_cause_and_fix():
    fake = "FAKE-enrich-value-123456"
    out = finding_detail.enrich_finding(_row(
        tool="gitleaks", rule_id="generic-api-key",
        message=f"found api_key = {fake} in code",
        ai_explanation=f"hardcoded key {fake}",
        fix_diff=f'-api_key = "{fake}"\n+api_key = env()',
        fix_explanation=f"remove the key {fake}",
        fix_caveats=f"rotate the secret {fake}"))
    assert fake not in str(out)
    assert out["secret"]["detected"] is True
    assert out["secret"]["masked"] is True
    assert out["secret"]["note_ar"] and out["secret"]["note_en"]
    assert "•••" in out["cause"]["text_en"]
    assert "•••" in out["fix"]["diff"]


def test_enrich_gitleaks_without_value_detected_not_masked():
    out = finding_detail.enrich_finding(_row(
        tool="gitleaks", rule_id="aws-access-token",
        message="AWS access token detected in config.py"))
    assert out["secret"]["detected"] is True
    assert out["secret"]["masked"] is False
    assert out["secret"]["note_ar"] and out["secret"]["note_en"]


def test_enrich_secret_rule_and_plain_finding():
    out = finding_detail.enrich_finding(_row(
        rule_id="hardcoded-secret",
        message="Hardcoded secret in source"))
    assert out["secret"]["detected"] is True
    out = finding_detail.enrich_finding(_row())
    assert "secret" not in out
    assert out["dependency"] is None


# ---------------------------------------------------------------------------
# enrich_finding: dependency block
# ---------------------------------------------------------------------------

def test_dependency_fixed_in_with_cve():
    out = finding_detail.enrich_finding(_row(
        tool="osv", rule_id="GHSA-fake-1234", severity="warning",
        message=("Django 3.2.0: SQL injection in query "
                 "[GHSA-fake-1234 / CVE-2021-12345]. "
                 "Fixed in: 3.2.5."),
        file="requirements.txt"))
    assert out["dependency"] == {
        "package": "Django",
        "current_version": "3.2.0",
        "affected_version": "3.2.0",
        "advisory_id": "GHSA-fake-1234",
        "cve": "CVE-2021-12345",
        "fixed_version": "3.2.5",
        "ecosystem": None,
        "source": "osv",
    }


def test_dependency_upgrade_without_cve_or_fixed():
    out = finding_detail.enrich_finding(_row(
        tool="osv", rule_id="PYSEC-2021-1", severity="warning",
        message=("requests 2.19.0: certificate verification issue "
                 "[PYSEC-2021-1]. "
                 "Fix: upgrade to a patched release."),
        file="requirements.txt"))
    dep = out["dependency"]
    assert dep["package"] == "requests"
    assert dep["current_version"] == "2.19.0"
    assert dep["advisory_id"] == "PYSEC-2021-1"
    assert dep["cve"] is None
    assert dep["fixed_version"] is None
    assert dep["ecosystem"] is None
    assert dep["source"] == "osv"


def test_dependency_aggregated_with_ecosystem():
    # scanner/sca_diff.py aggregated shape.
    out = finding_detail.enrich_finding(_row(
        tool="osv", rule_id="GHSA-fake-1234", severity="warning",
        message=("django 3.2.0 (PyPI): 2 known vulnerabilities "
                 "[GHSA-fake-1234, PYSEC-2021-1]. CVE-2021-12345. "
                 "Highest severity: HIGH. Fixed in: 3.2.5, 4.0.1."),
        file="requirements.txt"))
    dep = out["dependency"]
    assert dep["package"] == "django"
    assert dep["ecosystem"] == "PyPI"
    assert dep["advisory_id"] == "GHSA-fake-1234"
    assert dep["cve"] == "CVE-2021-12345"
    assert dep["fixed_version"] == "3.2.5"


def test_dependency_parse_failure_and_non_osv_are_none():
    out = finding_detail.enrich_finding(_row(
        tool="osv", rule_id="unknown", severity="warning",
        message="something is vulnerable, please upgrade soon"))
    assert out["dependency"] is None
    # Same message shape from another tool is not an OSV dependency.
    out = finding_detail.enrich_finding(_row(
        tool="semgrep",
        message=("Django 3.2.0: issue [GHSA-fake-1234]. "
                 "Fixed in: 3.2.5.")))
    assert out["dependency"] is None
    assert finding_detail.parse_osv_dependency(None) is None
    assert finding_detail.parse_osv_dependency("") is None
