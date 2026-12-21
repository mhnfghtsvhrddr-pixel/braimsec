"""Evidence snippets for findings — limited, masked BEFORE storage.

Design (retention-consistent with the Trust Center): a finding keeps
only a short excerpt of the flagged lines — the flagged range plus one
context line on each side, at most ``MAX_LINES`` lines, each line at
most ``MAX_LINE_CHARS`` characters — never the whole file. Secret
values inside the excerpt are masked by :func:`mask_secrets` here, at
extraction time, before the snippet can reach any storage or report
path. The API layer (``api/secret_mask.py``) re-masks on display as
defense in depth; this module is deliberately self-contained because
the scan sandbox image ships ``scanner/`` without ``api/``.

Masking policy mirrors ``api/secret_mask.py``: a long value keeps only
its first 4 and last 2 characters (``abcd•••yz``) so the owner can
recognise *which* credential was exposed; a short value becomes
``•••`` outright. The full value is never retained.
"""
import os
import re

MAX_LINES = 5
MAX_LINE_CHARS = 200
MAX_SNIPPET_CHARS = 800
CONTEXT_LINES = 1

_BULLETS = "•••"
_LONG_VALUE_MIN = 11


def _mask_value(value):
    if len(value) >= _LONG_VALUE_MIN:
        return f"{value[:4]}{_BULLETS}{value[-2:]}"
    return _BULLETS


# Private-key blocks: keep the markers, drop the key material.
_PRIVATE_KEY_BLOCK = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
    r".*?"
    r"(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)",
    re.DOTALL,
)
_PRIVATE_KEY_ORPHAN = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
    r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]{8,}[ \t]*)+"
)

_URL_CREDENTIAL = re.compile(
    r"\b([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@:]+):([^\s/@]+)@")
_AUTH_SCHEME = re.compile(
    r"\b(Bearer|Basic)(\s+)([A-Za-z0-9._~+/=-]{7,}[A-Za-z0-9=])",
    re.IGNORECASE)

# Well-known token shapes (provider prefix required, so an ordinary
# hash/SHA with no secret context is never touched).
_KNOWN_TOKENS = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),                    # AWS
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),                  # GitHub
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),                # GitHub FG
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),                        # Groq
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),             # OpenAI
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),                # Slack
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
               r"\.[A-Za-z0-9_-]{10,}\b"),                          # JWT
)

# Assignments with a secret-shaped name: password/api_key/secret/token/…
# (quoted or bare name, = / : / := / => separators, quoted or bare value).
_SECRET_NAME = (
    r"[A-Za-z0-9_-]{0,63}?"
    r"(?:password|passwd|api[_-]?key|private[_-]?key"
    r"|client[_-]?secret|secret|token)"
    r"[A-Za-z0-9_-]{0,31}"
)
_ASSIGNMENT = re.compile(
    r"""
    (?<![A-Za-z0-9_])
    (?: (?P<nq>["'])(?=[A-Za-z_])(?P<qname>""" + _SECRET_NAME + r""")(?P=nq)
      | (?=[A-Za-z_])(?P<name>""" + _SECRET_NAME + r""") )
    (?P<sep>\s*(?:=>|:=|=|:)\s*)
    (?: "(?P<dq>(?:\\.|[^"\\\n])*)"
      | '(?P<sq>(?:\\.|[^'\\\n])*)'
      | `(?P<bq>[^`\n]*)`
      | (?P<uq>[^\s,;)\]}&'"]+) )
    """,
    re.VERBOSE | re.IGNORECASE,
)

# Values that are references/placeholders, not secrets: env lookups,
# attribute references, obvious placeholders. Masking them would only
# destroy evidence readability.
_PLACEHOLDER_WORDS = {
    "none", "null", "true", "false", "undefined", "nil", "redacted",
    "masked", "placeholder", "example", "changeme", "change-me",
    "your-key", "your_key", "your-secret", "your_secret",
    "your-token", "your_token", "your-password", "your_password",
}
_REFERENCE = re.compile(
    r"^(?:os\.environ|os\.getenv|process\.env|settings\.|config\.|"
    r"\$\{|\$[A-Z_]|secretKeyRef|valueFrom)", re.IGNORECASE)
# name suffixes that describe a secret rather than hold one
_NON_SECRET_SUFFIXES = {
    "count", "length", "len", "question", "hint", "policy", "required",
    "field", "name", "type", "header", "url", "endpoint", "expiry",
    "expires", "ttl", "algorithm", "algo", "strength", "score",
    "visible", "shown",
}
_SECRET_COMPONENTS = {"password", "passwd", "secret", "token"}
_SECRET_PAIRS = {("api", "key"), ("private", "key"), ("client", "secret")}
_SECRET_JOINED = {"apikey", "privatekey", "clientsecret"}


def _name_is_secret(name):
    parts = [p for p in re.split(r"[_\-]", name.lower()) if p]
    # camelCase split for names like apiKey / authToken
    if len(parts) == 1:
        parts = [p.lower() for p in
                 re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+",
                            name) if p]
    if not parts:
        return False
    if parts[-1] in _NON_SECRET_SUFFIXES and len(parts) > 1:
        return False
    joined = "".join(parts)
    if joined in _SECRET_JOINED:
        return True
    if any(p in _SECRET_COMPONENTS for p in parts):
        return True
    return any(pair in _SECRET_PAIRS
               for pair in zip(parts, parts[1:]))


def _mask_assignment(m):
    name = m.group("qname") or m.group("name") or ""
    if not _name_is_secret(name):
        return m.group(0)
    for grp, quote in (("dq", '"'), ("sq", "'"), ("bq", "`"), ("uq", "")):
        value = m.group(grp)
        if value is None:
            continue
        if (not value or _BULLETS in value  # already masked upstream
                or value.lower() in _PLACEHOLDER_WORDS
                or _REFERENCE.match(value)
                or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*"
                                r"(?:\.[A-Za-z_][A-Za-z0-9_]*)+", value)):
            return m.group(0)  # reference/placeholder: not a secret value
        prefix = m.group(0)[:m.start(grp) - m.start()]
        return f"{prefix}{_mask_value(value)}{quote}"
    return m.group(0)


def mask_secrets(text):
    """Mask secret values in ``text``; non-secret text is untouched."""
    if not text:
        return text
    text = _PRIVATE_KEY_BLOCK.sub(
        lambda m: f"{m.group(1)}\n{_BULLETS}\n{m.group(2)}", text)
    text = _PRIVATE_KEY_ORPHAN.sub(
        lambda m: f"{m.group(1)}\n{_BULLETS}", text)
    text = _URL_CREDENTIAL.sub(
        lambda m: f"{m.group(1)}{m.group(2)}:{_mask_value(m.group(3))}@",
        text)
    text = _AUTH_SCHEME.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_mask_value(m.group(3))}",
        text)
    for pattern in _KNOWN_TOKENS:
        text = pattern.sub(lambda m: _mask_value(m.group(0)), text)
    return _ASSIGNMENT.sub(_mask_assignment, text)


def extract_snippet(abs_path, line, end_line=None):
    """Masked, size-limited excerpt around ``line``..``end_line``.

    Returns ``{"snippet": str, "snippet_start_line": int,
    "end_line": int}`` or ``None`` when the file/line is unavailable
    (never raises: evidence is best-effort, absence is reported as
    absence, not invented).
    """
    try:
        line = int(line)
    except (TypeError, ValueError):
        return None
    if line < 1 or not abs_path or not os.path.isfile(abs_path):
        return None
    try:
        end_line = int(end_line) if end_line else line
    except (TypeError, ValueError):
        end_line = line
    end_line = max(line, end_line)
    try:
        with open(abs_path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError:
        return None
    if line > len(lines):
        return None
    end_line = min(end_line, len(lines))
    start = max(1, line - CONTEXT_LINES)
    stop = min(len(lines), end_line + CONTEXT_LINES)
    if stop - start + 1 > MAX_LINES:
        # Keep the flagged range centred; context is the first to go.
        stop = min(stop, start + MAX_LINES - 1)
        if end_line > stop:
            start = max(1, end_line - MAX_LINES + 1)
            stop = end_line
    excerpt = []
    for n in range(start, stop + 1):
        text = lines[n - 1].rstrip()
        if len(text) > MAX_LINE_CHARS:
            text = text[:MAX_LINE_CHARS] + "…"
        excerpt.append(text)
    snippet = mask_secrets("\n".join(excerpt))
    if len(snippet) > MAX_SNIPPET_CHARS:
        snippet = snippet[:MAX_SNIPPET_CHARS] + "…"
    return {"snippet": snippet, "snippet_start_line": start,
            "end_line": end_line}


def attach_evidence(finding, target_dir=None):
    """Add end_line/snippet to a normalized finding in place.

    ``finding["file"]`` may be absolute or relative to ``target_dir``
    (SCA reports target-relative paths). Existing end_line is kept;
    a missing one defaults to the start line. Returns the finding.
    """
    line = finding.get("line") or 1
    if not finding.get("end_line"):
        finding["end_line"] = line
    if finding.get("snippet"):
        finding["snippet"] = mask_secrets(finding["snippet"])
        return finding
    path = finding.get("file") or ""
    candidates = [path]
    if target_dir and path and not os.path.isabs(path):
        candidates.insert(0, os.path.join(target_dir, path))
    for cand in candidates:
        ev = extract_snippet(cand, line, finding.get("end_line"))
        if ev:
            finding.update(ev)
            break
    return finding
