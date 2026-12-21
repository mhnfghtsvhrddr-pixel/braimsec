"""Evidence snippet tests (scanner/evidence.py): limited + masked
before storage, end_line preserved."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from evidence import (  # noqa: E402
    MAX_LINES, MAX_SNIPPET_CHARS, attach_evidence, extract_snippet,
    mask_secrets,
)


def _write(tmp_path, lines):
    p = tmp_path / "app.py"
    p.write_text("\n".join(lines) + "\n")
    return str(p)


def test_snippet_limited_with_context(tmp_path):
    path = _write(tmp_path, [f"line{i}" for i in range(1, 51)])
    ev = extract_snippet(path, 25, 26)
    assert ev["snippet_start_line"] == 24
    assert ev["end_line"] == 26
    assert ev["snippet"].splitlines() == ["line24", "line25", "line26",
                                          "line27"]
    assert len(ev["snippet"].splitlines()) <= MAX_LINES
    assert len(ev["snippet"]) <= MAX_SNIPPET_CHARS


def test_snippet_masks_secret_before_storage(tmp_path):
    secret = "sk-proj-abcdefghijklmnopqrstuvwxyz0123456789"
    path = _write(tmp_path, ["import os",
                             f'api_key = "{secret}"',
                             "print(api_key)"])
    ev = extract_snippet(path, 2, 2)
    assert secret not in ev["snippet"]
    assert "sk-p" in ev["snippet"]  # first-4 recognition only


def test_mask_assignment_and_reference():
    assert "hunter2plaintext" not in mask_secrets(
        "DB_PASSWORD=hunter2plaintext")
    # References/placeholders/descriptors are not secret values.
    assert mask_secrets('x = os.environ["API_KEY"]') == \
        'x = os.environ["API_KEY"]'
    assert mask_secrets("token_count = 5") == "token_count = 5"
    assert mask_secrets('api_key = "changeme"') == 'api_key = "changeme"'


def test_mask_known_tokens_and_url_credentials():
    assert "AKIAIOSFODNN7EXAMPLE" not in mask_secrets(
        "key = AKIAIOSFODNN7EXAMPLE")
    masked = mask_secrets("postgres://app:s3cr3tpassw0rd@db:5432/x")
    assert "s3cr3tpassw0rd" not in masked
    assert "@db:5432" in masked


def test_attach_evidence_relative_and_missing(tmp_path):
    _write(tmp_path, ["a = 1", "b = 2"])
    f = {"file": "app.py", "line": 2}
    attach_evidence(f, str(tmp_path))
    assert f["end_line"] == 2
    assert "b = 2" in f["snippet"]
    missing = {"file": "nope.py", "line": 1}
    attach_evidence(missing, str(tmp_path))
    assert "snippet" not in missing  # absence reported, not invented
    assert missing["end_line"] == 1


def test_extract_snippet_out_of_range(tmp_path):
    path = _write(tmp_path, ["only"])
    assert extract_snippet(path, 99) is None
    assert extract_snippet(path, 0) is None
    assert extract_snippet("/nonexistent/x.py", 1) is None
