"""Contextual risk ranking — transparent, deterministic, explainable.

Every finding gets a 0-100 ``risk`` score built from named factors,
each carrying its points and a bilingual explanation, so a customer
can always see *why* a finding ranks where it does:

    {"score": 0-100, "band": "critical|high|medium|low",
     "factors": [{"factor": str, "points": int,
                  "explanation_en": str, "explanation_ar": str}, ...],
     "method": "braimsec-risk-v1"}

Inputs (only what the finding actually carries — absent fields add
nothing, never invented):
  - base severity (engine error/warning/medium/note, folded aliases ok)
  - rule family (RCE/SQLi/secret/SSRF/… keywords in rule_id+message)
  - secret type for gitleaks findings (private key / cloud key > generic)
  - OSV fields when present: CVSS base score (numeric, or computed
    from a CVSS v3 vector), known-exploited / EPSS when recorded
  - exposure hints in the file path (prod config, CI workflows, IaC)
  - test/fixture path discount (still reported, ranked lower)
  - AI verdict when present (opinion, small weight, labelled as such)

The score is a triage ordering aid, not a probability of exploitation
and not a substitute for the severity itself; severity is never
changed by ranking.
"""
import math
import re

RISK_METHOD = "braimsec-risk-v1"

_BASE = {
    "error": 60, "critical": 60,
    "warning": 45, "high": 45,
    "medium": 30,
    "note": 12, "low": 12, "info": 12,
}
_BASE_LABEL = {
    "error": ("critical severity", "خطورة حرجة"),
    "critical": ("critical severity", "خطورة حرجة"),
    "warning": ("high severity", "خطورة عالية"),
    "high": ("high severity", "خطورة عالية"),
    "medium": ("medium severity", "خطورة متوسطة"),
    "note": ("low severity", "خطورة منخفضة"),
    "low": ("low severity", "خطورة منخفضة"),
    "info": ("low severity", "خطورة منخفضة"),
}

# (keywords, points, en, ar) — first match wins, most dangerous first.
_FAMILIES = (
    (("command-injection", "command_injection", "os-command",
      "shell-injection", "code-injection", "remote-code", "rce",
      "deserial", "pickle", "eval", "script-injection"),
     15, "code/command execution family", "عائلة تنفيذ كود/أوامر"),
    (("sql-injection", "sqli", "sql_injection"),
     14, "SQL injection family", "عائلة حقن SQL"),
    (("ssrf", "server-side-request"),
     10, "SSRF family (server-side request forgery)",
     "عائلة SSRF (تزوير طلب من الخادم)"),
    (("xss", "cross-site-scripting"),
     9, "cross-site scripting family", "عائلة XSS"),
    (("path-traversal", "directory-traversal", "zip-slip"),
     9, "path traversal family", "عائلة تجاوز المسارات"),
    (("privileged", "host-network", "hostnetwork", "run-as-root",
      "sg-inline-open", "sg-rule-open", "s3-public"),
     12, "exposure/privilege-escalation misconfiguration",
     "إعداد خاطئ يكشف الخدمة أو يرفع الصلاحيات"),
    (("open-redirect", "weak-crypto", "weak-hash", "weak-random",
      "insecure-random", "md5", "sha1"),
     4, "weakening issue (redirect/crypto/randomness)",
     "نقطة إضعاف (إعادة توجيه/تشفير/عشوائية)"),
)

# Secret type by gitleaks rule id: a private key or cloud credential
# is directly usable; a generic high-entropy string may not be.
_SECRET_TYPES = (
    (("private-key", "private_key", "ssh-key", "pgp"),
     22, "exposed private key", "مفتاح خاص مكشوف"),
    (("aws", "gcp", "azure", "google-api", "github", "gitlab",
      "stripe", "twilio", "sendgrid", "mailgun", "slack", "npm",
      "pypi", "docker", "kubernetes-secret", "jwt"),
     18, "exposed provider credential (directly usable)",
     "بيانات اعتماد مزوّد مكشوفة (قابلة للاستخدام مباشرة)"),
    (("generic", "high-entropy"),
     8, "possible generic secret (unverified type)",
     "سرّ عام محتمل (نوع غير مؤكد)"),
)

_EXPOSURE_HINTS = (
    ((".github/workflows/", ".gitlab-ci", "jenkinsfile"),
     8, "CI/CD pipeline file (runs with build secrets)",
     "ملف خط أنابيب CI/CD (يعمل بأسرار البناء)"),
    (("prod", "production", "live"),
     7, "path hints at production configuration",
     "المسار يشير إلى إعدادات إنتاج"),
    ((".tf", "dockerfile", "k8s", "kubernetes", "helm", "deployment",
      "ingress"),
     5, "infrastructure/deployment configuration",
     "إعدادات بنية تحتية/نشر"),
    (("public/", "www/", "static/", "frontend", "client"),
     4, "path hints at publicly served code",
     "المسار يشير إلى كود معروض للعامة"),
)

_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__|fixtures?|testdata|examples?|samples?|"
    r"benchmark|corpus)(/|$)|(^|/)test_[^/]+$|_test\.[^/]+$|"
    r"\.(test|spec)\.[^/]+$", re.IGNORECASE)


def _factor(name, points, en, ar):
    return {"factor": name, "points": points,
            "explanation_en": en, "explanation_ar": ar}


# ---------------------------------------------------------------------------
# CVSS v3.x base score from vector (FIRST CVSS 3.1 specification).
# Returns None for anything that is not a parseable v3 vector — the
# caller then simply adds no CVSS factor instead of guessing.
# ---------------------------------------------------------------------------

_CVSS_VALUES = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR_U": {"N": 0.85, "L": 0.62, "H": 0.27},
    "PR_C": {"N": 0.85, "L": 0.68, "H": 0.5},
    "UI": {"N": 0.85, "R": 0.62},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}


def _round_up(v):
    # CVSS 3.1 round-up to one decimal (integer arithmetic per spec).
    int_input = int(round(v * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (math.floor(int_input / 10000) + 1) / 10.0


def cvss3_base_score(vector):
    """CVSS:3.0/3.1 vector string -> base score (0.0-10.0) or None."""
    if not isinstance(vector, str):
        return None
    parts = vector.strip().split("/")
    if not parts or not parts[0].upper().startswith("CVSS:3"):
        return None
    m = {}
    for part in parts[1:]:
        if ":" not in part:
            return None
        k, v = part.split(":", 1)
        m[k.upper()] = v.upper()
    try:
        scope = m["S"]
        if scope not in ("U", "C"):
            return None
        av = _CVSS_VALUES["AV"][m["AV"]]
        ac = _CVSS_VALUES["AC"][m["AC"]]
        pr = _CVSS_VALUES["PR_" + scope][m["PR"]]
        ui = _CVSS_VALUES["UI"][m["UI"]]
        c = _CVSS_VALUES["C"][m["C"]]
        i = _CVSS_VALUES["I"][m["I"]]
        a = _CVSS_VALUES["A"][m["A"]]
    except KeyError:
        return None
    isc_base = 1 - ((1 - c) * (1 - i) * (1 - a))
    if scope == "U":
        isc = min(isc_base, 0.915)
        impact = 6.42 * isc
    else:
        # Spec (scope changed): ISC = 7.52*(ISCBase-0.029)
        #   - 3.25*(ISCBase-0.02)^15; Impact = ISC.
        impact = (7.52 * (isc_base - 0.029)
                  - 3.25 * (isc_base - 0.02) ** 15) \
            if isc_base > 0 else 0.0
    exploitability = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0
    if scope == "U":
        return _round_up(min(impact + exploitability, 10.0))
    return _round_up(min(1.08 * (impact + exploitability), 10.0))


def _cvss_of(finding):
    """Numeric CVSS from finding fields, or computed from a vector."""
    for key in ("cvss_score", "cvss", "cvss_base_score"):
        v = finding.get(key)
        if isinstance(v, (int, float)) and 0 <= v <= 10:
            return float(v), "recorded CVSS base score"
        if isinstance(v, str):
            score = cvss3_base_score(v)
            if score is not None:
                return score, "CVSS base score computed from vector"
            try:
                num = float(v)
            except ValueError:
                continue
            if 0 <= num <= 10:
                return num, "recorded CVSS base score"
    vector = finding.get("cvss_vector")
    score = cvss3_base_score(vector) if vector else None
    if score is not None:
        return score, "CVSS base score computed from vector"
    return None, None


def score_finding(finding):
    """-> risk dict for one normalized finding (see module docstring)."""
    finding = finding or {}
    factors = []
    sev = str(finding.get("severity") or "warning").strip().lower()
    base = _BASE.get(sev, 30)
    en, ar = _BASE_LABEL.get(sev, ("unclassified severity", "خطورة غير مصنفة"))
    factors.append(_factor("base_severity", base,
                           f"Base: {en} ({sev})", f"الأساس: {ar} ({sev})"))

    tool = str(finding.get("tool") or "").lower()
    rule = str(finding.get("rule_id") or "").lower()
    message = str(finding.get("message") or "").lower()
    hay = f"{rule} {message}"
    path = str(finding.get("file") or "").replace("\\", "/").lower()

    if tool == "gitleaks" or "secret" in rule or "credential" in rule:
        for keywords, points, en, ar in _SECRET_TYPES:
            if any(k in rule for k in keywords):
                factors.append(_factor("secret_type", points,
                                       f"Secret type: {en}",
                                       f"نوع السرّ: {ar}"))
                break
        else:
            factors.append(_factor(
                "secret_type", 12,
                "Secret type: exposed credential",
                "نوع السرّ: بيانات اعتماد مكشوفة"))
    else:
        for keywords, points, en, ar in _FAMILIES:
            if any(k in hay for k in keywords):
                factors.append(_factor("rule_family", points,
                                       f"Rule family: {en}",
                                       f"عائلة القاعدة: {ar}"))
                break

    cvss, cvss_src = _cvss_of(finding)
    if cvss is not None:
        # CVSS 0-10 mapped to -10..+25 around the severity base: a
        # 9.8 advisory outranks a plain critical, a 3.0 one sinks.
        points = round((cvss - 5.0) * 5)
        factors.append(_factor(
            "cvss", points,
            f"{cvss_src}: {cvss:.1f}/10",
            f"درجة CVSS الأساسية: {cvss:.1f}/10"))
    if finding.get("known_exploited") or finding.get("kev"):
        factors.append(_factor(
            "known_exploited", 15,
            "Listed as known-exploited (KEV-style flag present)",
            "مُدرجة كمستغَلّة فعلياً (علم KEV موجود)"))
    epss = finding.get("epss")
    if isinstance(epss, (int, float)) and 0 <= epss <= 1:
        factors.append(_factor(
            "epss", round(epss * 10),
            f"EPSS exploitation probability: {epss:.3f}",
            f"احتمالية الاستغلال EPSS: {epss:.3f}"))
    if finding.get("fixed_version"):
        factors.append(_factor(
            "fix_available", 2,
            "A fixed version exists (quick win)",
            "يوجد إصدار مُصلح (معالجة سريعة)"))

    for keywords, points, en, ar in _EXPOSURE_HINTS:
        if any(k in path for k in keywords):
            factors.append(_factor("exposure_hint", points,
                                   f"Exposure hint: {en}",
                                   f"مؤشر تعرّض: {ar}"))
            break
    if _TEST_PATH.search(path):
        factors.append(_factor(
            "test_path_discount", -15,
            "Test/fixture/example path (ranked lower, still reported)",
            "مسار اختبار/عيّنة/مثال (مرتبة أدنى، ما تزال مُبلّغة)"))

    verdict = str(finding.get("ai_verdict") or "").lower()
    if verdict == "vulnerable":
        factors.append(_factor(
            "ai_verdict", 5,
            "AI review judged it vulnerable (opinion, small weight)",
            "راجعها الذكاء الاصطناعي واعتبرها ثغرة (رأي، وزن صغير)"))
    elif verdict == "false_positive":
        factors.append(_factor(
            "ai_verdict", -10,
            "AI review judged it a likely false positive (opinion)",
            "اعتبرها الذكاء الاصطناعي إيجابية كاذبة محتملة (رأي)"))

    score = max(0, min(100, sum(f["points"] for f in factors)))
    band = ("critical" if score >= 75 else "high" if score >= 55
            else "medium" if score >= 35 else "low")
    return {"score": score, "band": band, "factors": factors,
            "method": RISK_METHOD}


def attach_risk(finding):
    """Add/refresh finding['risk'] in place; returns the finding."""
    finding["risk"] = score_finding(finding)
    return finding


def sort_by_risk(findings):
    """Findings sorted by risk score desc (stable, deterministic ties).

    Computes risk for findings that do not carry one yet (stored rows
    from older scans), so ordering is always explainable.
    """
    def key(f):
        risk = f.get("risk")
        if not isinstance(risk, dict) or "score" not in risk:
            risk = attach_risk(f)["risk"]
        return (-risk["score"], str(f.get("file") or ""),
                f.get("line") or 0, str(f.get("rule_id") or ""))
    return sorted(findings or [], key=key)
