"""Pure enrichment of one finding row for the rich security report.

``enrich_finding(row)`` takes a plain dict (a findings row, optionally
joined with triage columns) and returns a copy with four additions:

- ``severity_folded``: critical/high/medium/low, same mapping as
  certificates.fold_counts (error->critical, warning->high,
  medium->medium, note/info/low->low; anything unknown folds to low,
  matching the overview's ``severity or "note"`` default).
- ``cause``: {text_ar, text_en, source}. Prefers the stored AI triage
  explanation (source ``ai_triage``), then the stored AI fix
  explanation (``ai_fix``), else an honest template built from the
  rule's own tool/rule/message (``rule_message``). Stored AI prose is
  a single text in whichever language the model wrote, so it fills
  both language fields verbatim — this module never machine-translates
  or invents a second version.
- ``reproduction``: {steps_ar, steps_en, source=safe_verification}.
  Verification steps on the customer's own code only: open the
  file/line, review the flagged pattern and its data flow by reading,
  confirm behaviour in a local/dev copy with benign inputs, then fix
  and re-scan. No exploitation instructions, no payloads, ever.
- ``fix``: {text_ar, text_en, diff, source, confidence, caveats,
  checks, generated_at}. A stored AI diff is returned as-is
  (``ai_fix_cached``); else the AI triage fix text (``ai_triage``, no
  diff); else generic, text-only guidance matched by rule/message
  keywords (``generic_guidance``) — prose only, never invented code.

No I/O, no DB, no LLM: deterministic and unit-testable.
"""
import json
import re

_SEVERITY_FOLD = {
    "error": "critical", "critical": "critical",
    "warning": "high", "high": "high",
    "medium": "medium",
    "note": "low", "low": "low", "info": "low",
}

SEVERITIES_FOLDED = ("critical", "high", "medium", "low")


def fold_severity(raw) -> str:
    """Fold one engine severity into critical/high/medium/low."""
    return _SEVERITY_FOLD.get(str(raw or "").strip().lower(), "low")


def _text(value) -> str:
    return value.strip() if isinstance(value, str) else ""


def _ltr(value: str) -> str:
    """Wrap a Latin-script token in bidi isolates so Arabic prose
    around it keeps its reading order (rule ids, file paths)."""
    return f"\u2066{value}\u2069" if value else value


def _cause(row: dict) -> dict:
    ai = _text(row.get("ai_explanation"))
    if ai:
        return {"text_ar": ai, "text_en": ai, "source": "ai_triage"}
    fix_exp = _text(row.get("fix_explanation"))
    if fix_exp:
        return {"text_ar": fix_exp, "text_en": fix_exp, "source": "ai_fix"}
    tool = _text(row.get("tool")) or "scanner"
    rule = _text(row.get("rule_id")) or "unknown-rule"
    message = _text(row.get("message"))
    file = _text(row.get("file"))
    line = row.get("line")
    where_ar = f" في {_ltr(file)}" + (f" (السطر {line})" if line else "") \
        if file else ""
    where_en = f" in {file}" + (f" (line {line})" if line else "") \
        if file else ""
    msg_ar = f" رسالة القاعدة: {_ltr(message)}." if message else ""
    msg_en = f": {message}" if message else ""
    return {
        "text_ar": (f"رصدت أداة {_ltr(tool)} النمط «{_ltr(rule)}»{where_ar}.{msg_ar} "
                    "هذا وصف القاعدة نفسها كما سجّلها الفحص، وليس "
                    "تحليلاً إضافياً — راجع الكود عند هذا الموضع "
                    "للتأكد من السياق قبل أي تعديل."),
        "text_en": (f"The {tool} scanner flagged the pattern "
                    f"\"{rule}\"{where_en}{msg_en}. This is the rule's "
                    "own description as recorded by the scan, not an "
                    "additional analysis — review the code at this "
                    "location to confirm the context before changing "
                    "anything."),
        "source": "rule_message",
    }


def _reproduction(row: dict) -> dict:
    file = _text(row.get("file"))
    line = row.get("line")
    rule = _text(row.get("rule_id")) or "unknown-rule"
    loc_ar = f"{_ltr(file)}" + (f" عند السطر {line}" if line else "") \
        if file else "الموضع المذكور في النتيجة"
    loc_en = f"{file}" + (f" at line {line}" if line else "") \
        if file else "the location named in the finding"
    return {
        "steps_ar": [
            f"افتح {loc_ar} في نسختك من الكود واقرأ الدالة أو الكتلة "
            "المحيطة كاملة، لا السطر وحده.",
            f"راجع النمط الذي رصدته القاعدة «{_ltr(rule)}»: من أين تأتي "
            "البيانات التي تصل إليه، وهل تمرّ بتحقق أو تنقية قبل "
            "الوصول؟ تتبّع ذلك بقراءة الكود فقط.",
            "في نسخة محلية أو بيئة تجريبية من مشروعك (ليس الإنتاج)، "
            "شغّل اختباراتك الحالية أو أضف اختباراً بسيطاً بمدخلات "
            "عادية وحميدة يؤكد سلوك هذا الموضع كما تتوقعه.",
            "طبّق الإصلاح، أعد تشغيل الاختبارات، ثم أعد الفحص "
            "بـBraimSec وتأكد أن النتيجة اختفت أو حدّث حالتها في "
            "الفرز (triage) إن كانت إيجابية كاذبة موثّقة.",
        ],
        "steps_en": [
            f"Open {loc_en} in your copy of the code and read the whole "
            "surrounding function or block, not just the single line.",
            f"Review the pattern flagged by rule \"{rule}\": where does "
            "the data reaching it come from, and is it validated or "
            "sanitized on the way? Trace this by reading the code only.",
            "In a local copy or a staging environment of your project "
            "(never production), run your existing tests or add a "
            "simple test with ordinary, benign inputs that confirms "
            "this code behaves as you expect.",
            "Apply the fix, re-run the tests, then re-scan with "
            "BraimSec and confirm the finding is gone — or update its "
            "triage state if it is a documented false positive.",
        ],
        "source": "safe_verification",
    }


# Generic, text-only fix guidance keyed by rule/message keywords.
# Prose only: no code snippets, no invented patches. Order matters —
# the first matching topic wins, most specific first.
_GUIDANCE = (
    (r"hardcod|secret|api[_-]?key|private[_-]?key|access[_-]?token|"
     r"credential",
     "أزل السرّ من الكود ومن تاريخ المستودع، ودوّره (أصدر قيمة جديدة "
     "وأبطل القديمة) لأن أي قيمة نُشرت تُعدّ مكشوفة، ثم اقرأه وقت "
     "التشغيل من متغيرات البيئة أو مدير أسرار، وأضف ملفات الإعدادات "
     "الحساسة إلى قائمة التجاهل في نظام التحكم بالإصدارات.",
     "Remove the secret from the code and from repository history, and "
     "rotate it (issue a new value and revoke the old one) because "
     "any published value must be treated as exposed. Then read it at "
     "runtime from environment variables or a secrets manager, and "
     "add sensitive config files to your version-control ignore list."),
    (r"\bsql\b|sqli|sql[_-]?injection",
     "استخدم الاستعلامات المُعامَلة (parameterized queries) أو روابط "
     "ORM التي تمرّر القيم كمعاملات منفصلة عن نص الاستعلام، ولا "
     "تبنِ الاستعلام بدمج مدخلات المستخدم في النص أبداً. راجع كل "
     "موضع يبني استعلاماً ديناميكياً في نفس الملف.",
     "Use parameterized queries or ORM bindings that pass values as "
     "parameters separate from the query text, and never build a "
     "query by concatenating user input into it. Review every place "
     "in the same file that builds a query dynamically."),
    (r"\bxss\b|cross[_-]?site[_-]?scripting",
     "رمّز أي بيانات قادمة من المستخدم عند إخراجها إلى HTML بحسب "
     "سياق الإخراج (نص، خاصية، رابط)، واعتمد على الترميز التلقائي "
     "في إطار العمل بدل إدخال HTML خام، وراجع أي موضع يتجاوز "
     "الترميز الافتراضي.",
     "Encode any user-supplied data when rendering it into HTML, "
     "according to the output context (text, attribute, URL), rely on "
     "your framework's automatic escaping instead of inserting raw "
     "HTML, and review any place that bypasses the default escaping."),
    (r"\bssrf\b|server[_-]?side[_-]?request",
     "لا تجعل الخادم يطلب عناوين يتحكم بها المستخدم مباشرة: اعتمد "
     "قائمة سماح بالمضيفين المتوقعين، وتحقق من المخطط والمضيف بعد "
     "حلّ DNS، وامنع الوصول إلى عناوين الشبكة الداخلية وخدمات "
     "البيانات الوصفية السحابية.",
     "Do not let the server fetch URLs controlled directly by users: "
     "allow-list the expected hosts, validate the scheme and host "
     "after DNS resolution, and block access to internal network "
     "addresses and cloud metadata services."),
    (r"deserial",
     "لا تفكّ تسلسل بيانات غير موثوقة بصيغ تنفّذ كوداً أثناء "
     "الفكّ؛ استخدم صيغة بيانات آمنة مثل JSON مع التحقق من البنية "
     "والأنواع، وإن لزم التسلسل الثنائي فوقّع البيانات وتحقق من "
     "التوقيع قبل الفكّ.",
     "Do not deserialize untrusted data with formats that can execute "
     "code during decoding; use a safe data format such as JSON with "
     "schema and type validation, and if binary serialization is "
     "unavoidable, sign the data and verify the signature before "
     "decoding."),
    (r"path[_-]?traversal|directory[_-]?traversal|\.\./",
     "لا تبنِ مسارات الملفات من مدخلات المستخدم مباشرة: حوّل "
     "المسار إلى صورته المطلقة، وتأكد أنه يبقى داخل المجلد المقصود "
     "قبل الفتح، وارفض أي مكوّنات مسار تتجاوز ذلك المجلد.",
     "Do not build file paths directly from user input: resolve the "
     "path to its absolute form, verify it stays inside the intended "
     "directory before opening it, and reject any path components "
     "that escape that directory."),
    (r"subprocess|command[_-]?injection|shell\s*=\s*true|os\.system|"
     r"\bexec[lvp]*\b",
     "تجنّب تمرير مدخلات المستخدم عبر صدفة الأوامر: نفّذ البرنامج "
     "مباشرة مع تمرير الوسائط كقائمة منفصلة، وتحقق من كل وسيط "
     "مقابل قائمة قيم متوقعة، ولا تفعّل وضع الصدفة إلا لسبب موثّق.",
     "Avoid passing user input through a command shell: run the "
     "program directly with arguments as a separate list, validate "
     "each argument against expected values, and do not enable shell "
     "mode without a documented reason."),
    (r"\beval\b|eval\s*\(|code[_-]?injection",
     "لا تنفّذ نصوصاً قادمة من مدخلات أو بيانات خارجية ككود؛ "
     "استبدل التقييم الديناميكي بجداول بحث أو محلّل آمن للصيغة "
     "المتوقعة، وتحقق من المدخلات مقابل قيم معروفة قبل أي استخدام.",
     "Never execute strings from user input or external data as code; "
     "replace dynamic evaluation with lookup tables or a safe parser "
     "for the expected format, and validate inputs against known "
     "values before any use."),
    (r"password|passwd",
     "خزّن كلمات السر مجزّأة بخوارزمية مخصصة لكلمات السر مع ملح "
     "فريد لكل مستخدم، ولا تخزّنها أو تسجّلها بنص صريح أبداً، "
     "وافرض حداً أدنى لطولها وتحققاً من عدم تسريبها عند الإنشاء.",
     "Store passwords hashed with a dedicated password-hashing "
     "algorithm and a unique salt per user, never store or log them "
     "in plain text, and enforce a minimum length plus a breached-"
     "password check at creation time."),
    (r"crypto|md5|sha1\b|weak[_-]?hash|insecure[_-]?random|\brandom\b",
     "استخدم بدائيات تشفير حديثة ومكتبات معروفة بدل الخوارزميات "
     "الضعيفة أو المصنوعة يدوياً، ومولّد أرقام عشوائية آمناً "
     "تشفيرياً لأي قيمة أمنية مثل الرموز والمفاتيح.",
     "Use modern cryptographic primitives from well-known libraries "
     "instead of weak or hand-rolled algorithms, and a "
     "cryptographically secure random generator for any security "
     "value such as tokens and keys."),
)

_GENERIC_DEFAULT = (
    "راجع الكود عند الموضع المذكور وطبّق مبدأ أقل صلاحية والتحقق "
    "من كل مدخل قبل استخدامه، ثم أعد الفحص للتأكد من زوال النتيجة. "
    "هذا إرشاد عام وليس إصلاحاً مولّداً لهذا الكود تحديداً — يمكنك "
    "طلب اقتراح إصلاح بالذكاء الاصطناعي لهذه النتيجة من اللوحة.",
    "Review the code at the flagged location, apply least privilege, "
    "and validate every input before use, then re-scan to confirm "
    "the finding is gone. This is general guidance, not a fix "
    "generated for this specific code — you can request an AI fix "
    "suggestion for this finding from the dashboard.",
)


def _generic_guidance(row: dict) -> tuple[str, str]:
    haystack = " ".join(
        _text(row.get(k)) for k in ("tool", "rule_id", "message")).lower()
    for pattern, text_ar, text_en in _GUIDANCE:
        if re.search(pattern, haystack):
            return text_ar, text_en
    return _GENERIC_DEFAULT


def _fix_checks(row: dict) -> dict:
    raw = row.get("fix_checks")
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(raw or "{}")
    except (TypeError, ValueError):
        return {}
    return parsed if isinstance(parsed, dict) else {}


def _fix(row: dict) -> dict:
    diff = _text(row.get("fix_diff"))
    if diff:
        explanation = _text(row.get("fix_explanation"))
        if not explanation:
            explanation_ar = ("إصلاح مقترح بالذكاء الاصطناعي ومخزّن "
                              "لهذه النتيجة؛ راجع الفرق (diff) "
                              "واختبره قبل التطبيق.")
            explanation_en = ("A stored AI-generated fix suggestion for "
                              "this finding; review the diff and test "
                              "it before applying.")
        else:
            explanation_ar = explanation_en = explanation
        return {
            "text_ar": explanation_ar,
            "text_en": explanation_en,
            "diff": row.get("fix_diff"),
            "source": "ai_fix_cached",
            "confidence": row.get("fix_confidence"),
            "caveats": row.get("fix_caveats"),
            "checks": _fix_checks(row),
            "generated_at": row.get("fix_generated_at"),
        }
    ai_fix = _text(row.get("ai_fix"))
    if ai_fix:
        return {
            "text_ar": ai_fix,
            "text_en": ai_fix,
            "diff": None,
            "source": "ai_triage",
            # ai_confidence rates the verdict, not this fix text —
            # reporting it here would mislabel it, so it stays null.
            "confidence": None,
            "caveats": None,
            "checks": {},
            "generated_at": None,
        }
    text_ar, text_en = _generic_guidance(row)
    return {
        "text_ar": text_ar,
        "text_en": text_en,
        "diff": None,
        "source": "generic_guidance",
        "confidence": None,
        "caveats": None,
        "checks": {},
        "generated_at": None,
    }


def enrich_finding(row: dict) -> dict:
    """Return a copy of ``row`` enriched for the security report."""
    out = dict(row or {})
    out["severity_folded"] = fold_severity(out.get("severity"))
    out["cause"] = _cause(out)
    out["reproduction"] = _reproduction(out)
    out["fix"] = _fix(out)
    return out
