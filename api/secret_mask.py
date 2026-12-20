"""Mask secret values in finding text before it reaches a report.

The gitleaks message itself carries no secret value, but semgrep
messages, stored AI explanations/fixes and fix diffs/snippets can
quote the flagged line verbatim — including the credential.  Every
text field that leaves through ``finding_detail.enrich_finding`` is
run through :func:`mask_secrets` first.

Masking policy: a long value keeps only its first 4 and last 2
characters (``abcd•••yz``) so a customer can still recognise *which*
credential was exposed; a short value becomes ``•••`` outright.  The
full value is never shown.

Deliberately conservative about context: a bare variable name with no
value (``os.environ["API_KEY"]``), a reference to a value held
elsewhere (``api_key = settings.api_key``), and ordinary hashes with
no secret context (a git SHA in a diff) are left untouched.
"""
import re

MASKED_FIELDS = (
    "message",
    "ai_explanation",
    "ai_fix",
    "fix_explanation",
    "fix_caveats",
    "fix_diff",
)

_BULLETS = "•••"
# Values at or below this length reveal nothing at all; longer ones
# keep first-4/last-2 (6 chars), which must stay a small fraction.
_LONG_VALUE_MIN = 11


def _mask_value(value: str) -> str:
    if len(value) >= _LONG_VALUE_MIN:
        return f"{value[:4]}{_BULLETS}{value[-2:]}"
    return _BULLETS


# ---------------------------------------------------------------------------
# Private-key blocks: keep the BEGIN/END markers (they identify the
# finding), drop the key material between them.
# ---------------------------------------------------------------------------

_PRIVATE_KEY_BLOCK = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
    r".*?"
    r"(-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)",
    re.DOTALL,
)
# Truncated block (snippet cut before END): mask the base64-ish lines
# that follow the header, stop at the first line that is not key
# material so surrounding code survives.
_PRIVATE_KEY_ORPHAN = re.compile(
    r"(-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----)"
    r"(?:[ \t]*\r?\n[ \t]*[A-Za-z0-9+/=]{8,}[ \t]*)+"
)


def _mask_private_keys(text: str) -> str:
    text = _PRIVATE_KEY_BLOCK.sub(
        lambda m: f"{m.group(1)}\n{_BULLETS}\n{m.group(2)}", text)
    return _PRIVATE_KEY_ORPHAN.sub(
        lambda m: f"{m.group(1)}\n{_BULLETS}", text)


# ---------------------------------------------------------------------------
# URL credentials: scheme://user:password@host — mask the password
# part only; the host/path stay readable.
# ---------------------------------------------------------------------------

_URL_CREDENTIAL = re.compile(
    r"\b([A-Za-z][A-Za-z0-9+.-]*://)([^\s/@:]+):([^\s/@]+)@"
)


def _mask_url_credentials(text: str) -> str:
    return _URL_CREDENTIAL.sub(
        lambda m: f"{m.group(1)}{m.group(2)}:"
                  f"{_mask_value(m.group(3))}@",
        text)


# ---------------------------------------------------------------------------
# Authorization schemes: Bearer / Basic followed by the credential.
# ---------------------------------------------------------------------------

_AUTH_SCHEME = re.compile(
    r"\b(Bearer|Basic)(\s+)"
    r"([A-Za-z0-9._~+/=-]{7,}[A-Za-z0-9=])",
    re.IGNORECASE,
)


def _mask_auth_schemes(text: str) -> str:
    return _AUTH_SCHEME.sub(
        lambda m: f"{m.group(1)}{m.group(2)}{_mask_value(m.group(3))}",
        text)


# ---------------------------------------------------------------------------
# Well-known token shapes.  Each requires a provider prefix, so an
# ordinary hash/commit SHA with no such context is never touched.
# ---------------------------------------------------------------------------

_KNOWN_TOKENS = (
    # AWS access key id
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    # GitHub personal access tokens (classic + fine-grained)
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b"),
    # Groq
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    # OpenAI (incl. sk-proj-...)
    re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b"),
    # Slack
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
    # JWT (header segment always starts with eyJ)
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
               r"\.[A-Za-z0-9_-]{10,}\b"),
)


def _mask_known_tokens(text: str) -> str:
    for pattern in _KNOWN_TOKENS:
        text = pattern.sub(lambda m: _mask_value(m.group(0)), text)
    return text


# ---------------------------------------------------------------------------
# Assignments: password / api_key / secret / token / private_key /
# client_secret (with prefixes/suffixes and camelCase variants),
# quoted or unquoted, ``=`` / ``:`` / ``:=`` / ``=>`` separators,
# optionally with a quoted name (JSON/YAML/dict style).
# ---------------------------------------------------------------------------

# The name must contain a secret keyword: a pattern that matched any
# ``name: value`` would consume e.g. ``note: api_key=...`` as one
# non-secret assignment and never rescan the inner secret one.  The
# callback still validates component boundaries (tokenizer,
# token_count) on the matched name.
_SECRET_NAME = (
    r"[A-Za-z0-9_-]{0,63}?"
    r"(?:password|passwd|api[_-]?key|private[_-]?key"
    r"|client[_-]?secret|secret|token)"
    r"[A-Za-z0-9_-]{0,31}"
)
# Quoted-name and bare-name alternatives are spelled out: a
# backreference to an optional quote group fails the whole match
# when the quote is absent, which would silently skip every plain
# ``api_key = ...`` assignment.  The lookbehind excludes word
# characters only, not ``-``: a diff removal line starts with
# ``-api_key = ...`` and must still match (a kebab name such as
# ``x-api-key`` matches from its first character anyway).
_ASSIGNMENT = re.compile(
    r"""
    (?<![A-Za-z0-9_])
    (?:
        (?P<nq>["'])(?=[A-Za-z_])(?P<qname>""" + _SECRET_NAME + r""")(?P=nq)
      | (?=[A-Za-z_])(?P<name>""" + _SECRET_NAME + r""")
    )
    (?P<sep>\s*(?:=>|:=|=|:)\s*)
    (?:
        "(?P<dq>(?:\\.|[^"\\\n])*)"
      | '(?P<sq>(?:\\.|[^'\\\n])*)'
      | `(?P<bq>[^`\n]*)`
      | (?P<uq>[^\s,;)\]}&'"]+)
    )
    """,
    re.VERBOSE | re.IGNORECASE,
)

_SECRET_COMPONENTS = {"password", "passwd", "secret", "token"}
_SECRET_PAIRS = {("api", "key"), ("private", "key"),
                 ("client", "secret")}
_SECRET_JOINED = {"apikey", "privatekey", "clientsecret"}
# A name ending in one of these describes the secret, it is not one:
# token_count=5, password_length=12, secret_question="..." stay.
_NON_SECRET_SUFFIXES = {
    "count", "length", "len", "question", "hint", "policy",
    "required", "field", "name", "type", "header", "url",
    "endpoint", "expiry", "expires", "ttl", "algorithm", "algo",
    "strength", "score", "visible", "shown",
}
_PLACEHOLDER_WORDS = {
    "none", "null", "true", "false", "undefined", "nil",
    "redacted", "masked", "placeholder", "example", "changeme",
    "change-me", "your-key", "your_key", "your-secret",
    "your_secret", "your-token", "your_token", "your-password",
    "your_password",
}
_DOTTED_REFERENCE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)+")
_SNAKE_IDENTIFIER = re.compile(r"[a-z_][a-z0-9]*(?:_[a-z0-9]+)+")


def _name_components(name: str) -> list:
    parts = []
    for chunk in re.split(r"[_-]+", name):
        # split camelCase: accessToken -> access, Token
        parts.extend(
            p.lower() for p in
            re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+"
                       r"|[0-9]+", chunk) if p)
    return parts


def _is_secret_name(name: str) -> bool:
    parts = _name_components(name)
    if not parts:
        return False
    if parts[-1] in _NON_SECRET_SUFFIXES:
        return False
    if any(p in _SECRET_COMPONENTS or p in _SECRET_JOINED
           for p in parts):
        return True
    if any(pair in _SECRET_PAIRS
           for pair in zip(parts, parts[1:])):
        return True
    # Joined-on prefix with no separator: mytoken, xapikey.  (Not
    # startswith: tokenizer/secretary must stay non-secret.)
    joined = "".join(parts)
    return joined.endswith(
        tuple(_SECRET_COMPONENTS | _SECRET_JOINED))


def _is_placeholder(value: str) -> bool:
    low = value.strip().lower()
    if not low or low in _PLACEHOLDER_WORDS:
        return True
    if _BULLETS in value or set(value) <= {"*", "x", "X", "."}:
        return True
    # Template / interpolation / redaction markers, not literals.
    return value.startswith(("${", "{{", "<", "%(", "*"))


def _mask_assignment(match: "re.Match") -> str:
    name = match.group("qname") or match.group("name")
    if not _is_secret_name(name):
        return match.group(0)
    sep = match.group("sep")
    nq = match.group("nq") or ""
    for group, quote in (("dq", '"'), ("sq", "'"), ("bq", "`")):
        value = match.group(group)
        if value is not None:
            if _is_placeholder(value):
                return match.group(0)
            return (f"{nq}{name}{nq}{sep}"
                    f"{quote}{_mask_value(value)}{quote}")
    value = match.group("uq")
    # Trailing sentence punctuation is not part of the value.
    stripped = value.rstrip(".")
    suffix = value[len(stripped):]
    value = stripped
    if not value or _is_placeholder(value):
        return match.group(0)
    # References to a value held elsewhere are not the secret:
    # api_key = os.environ.get("API_KEY"), token = settings.token,
    # password = user_input (code-style ``=`` with a snake_case name
    # on the left; env/YAML style NAME=value / name: value with a
    # snake_case value is a literal and still gets masked).
    if "(" in value or _DOTTED_REFERENCE.fullmatch(value):
        return match.group(0)
    if ("=" in sep and name != name.upper()
            and _SNAKE_IDENTIFIER.fullmatch(value)
            and not any(c.isdigit() for c in value)):
        return match.group(0)
    return f"{nq}{name}{nq}{sep}{_mask_value(value)}{suffix}"


def _mask_assignments(text: str) -> str:
    return _ASSIGNMENT.sub(_mask_assignment, text)


# ---------------------------------------------------------------------------
# Contextual mentions in prose: AI explanations quote the value after
# a keyword with no assignment syntax — "the hardcoded key <value>",
# "password is <value>".  Only a long, secret-looking value (letters
# + digits, token charset) is masked, so ordinary prose ("the token
# is expired", "secret management") is untouched, as is a bare value
# with no secret context at all.
# ---------------------------------------------------------------------------

_CONTEXTUAL = re.compile(
    r"\b(?P<kw>password|passwd|secret|token|api[ _-]?key"
    r"|private[ _-]?key|client[ _-]?secret|credential|key)\b"
    r"(?P<mid>\s+(?:is|was)\s+|\s+)"
    r"(?P<q>[\"'`]?)"
    r"(?P<val>[A-Za-z0-9][A-Za-z0-9._~+/=-]{9,})"
    r"(?P<q2>[\"'`]?)",
    re.IGNORECASE,
)


def _mask_contextual_match(match: "re.Match") -> str:
    value = match.group("val").rstrip(".")
    suffix = match.group("val")[len(value):]
    quote, quote2 = match.group("q"), match.group("q2")
    if quote and quote2 and quote != quote2:
        return match.group(0)
    if _is_placeholder(value):
        return match.group(0)
    if not (any(c.isdigit() for c in value)
            and any(c.isalpha() for c in value)):
        return match.group(0)
    return (f"{match.group('kw')}{match.group('mid')}{quote}"
            f"{_mask_value(value)}{quote2}{suffix}")


def _mask_contextual(text: str) -> str:
    return _CONTEXTUAL.sub(_mask_contextual_match, text)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def mask_secrets(text):
    """Return ``text`` with every recognised secret value masked.

    Non-string input (``None``, numbers) is returned unchanged so
    callers can pass row fields through blindly.
    """
    if not isinstance(text, str) or not text:
        return text
    text = _mask_private_keys(text)
    text = _mask_url_credentials(text)
    text = _mask_auth_schemes(text)
    text = _mask_known_tokens(text)
    text = _mask_assignments(text)
    text = _mask_contextual(text)
    return text


def mask_finding(row: dict) -> dict:
    """Return a copy of ``row`` with its text fields secret-masked.

    Only :data:`MASKED_FIELDS` are touched; the input is not mutated
    and missing/``None`` fields stay as they are.
    """
    out = dict(row or {})
    for field in MASKED_FIELDS:
        if isinstance(out.get(field), str):
            out[field] = mask_secrets(out[field])
    return out
