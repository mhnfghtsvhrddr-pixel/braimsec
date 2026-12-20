"""Dashboard smoke tests for the rich security scan report UI.

index.html must carry, inside the security tab: Helium-style panels in
our dark identity (SVG severity donut from severity_percent, total
findings/targets, running/waiting/done scan states, open-by-severity
bars, real triage cards from summary.triage — no invented Ignored),
a finding-details accordion fed by GET /api/security/findings with
severity/triage filters (cause, safe reproduction, fix text + diff,
honest no-diff note, askFix reuse), and a rescan-after-fix button
(POST /api/scans/{id}/rescan, disabled with an explanation when no API
key is saved, separate polling timer) — all escaped, i18n ar+en,
sec- prefixed CSS that wraps on phones.
"""
import os
import re
import shutil
import subprocess
import tempfile

HTML = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                    "index.html")


def _html():
    with open(HTML, encoding="utf-8") as f:
        return f.read()


def _sec_block(h):
    start = h.index("/* ---------- لوحة التحكم الأمنية ---------- */")
    end = h.index("/* ---------- شهادات الأمان ---------- */")
    return h[start:end]


def test_panels_donut_bars_triage():
    h = _html()
    block = _sec_block(h)
    assert "function renderSecPanels(" in block
    # donut from severity_percent, SVG only, no chart library
    assert "s.severity_percent" in block
    assert 'class="sec-donut"' in block
    assert "stroke-dasharray" in block
    assert "cdn" not in h.lower()
    # totals + scan states from the new summary fields
    for needle in ("s.targets", "s.scans_running", "s.scans_waiting",
                   "s.scans_done", "s.open_by_severity", "s.triage"):
        assert needle in block, needle
    assert "sec-bar-fill" in block
    assert "sec-triage-card" in block
    # only the five real triage states; Ignored is never invented
    for k in ("open", "in_progress", "fixed", "false_positive",
              "accepted_risk"):
        assert f'"{k}"' in block, k
    assert "ignored" not in block.lower()
    assert "secr.tri_ignored" not in h
    # panels render inside the overview, before the findings section
    assert "renderSecPanels(data.summary)" in block
    assert "renderSecFindingsShell()" in block


def test_findings_accordion_and_filters():
    h = _html()
    block = _sec_block(h)
    assert "function renderSecFindingsShell(" in block
    assert "async function loadSecFindings(" in block
    assert "function renderSecFinding(" in block
    # filters call the contract endpoint with its parameters
    assert '"/security/findings"' in block
    assert 'qp.set("severity", secFindSev)' in block
    assert 'qp.set("triage_status", secFindTriage)' in block
    assert 'id="sec-find-triage"' in block
    assert "data-sec-sev" in block
    # accordion item: severity chip + file:line + rule in the summary
    assert '<details class="sec-finding">' in block
    assert "sec-f-sev" in block and "sec-f-loc" in block
    # cause / reproduction / fix per UI language, with source chips
    for needle in ('secPick(f.cause, "text_ar", "text_en")',
                   "steps_ar", "steps_en",
                   'secPick(f.fix, "text_ar", "text_en")',
                   "secSrcChip((f.cause || {}).source)",
                   "secSrcChip((f.reproduction || {}).source)",
                   "secSrcChip((f.fix || {}).source)"):
        assert needle in block, needle
    # diff in <pre class=diff>, honest note instead of an invented diff
    assert '<pre class="diff sec-diff">${esc(fixDiff)}</pre>' in block
    assert 't("secr.fix_no_diff")' in block
    assert '"secr.findings_empty"' in block
    assert '"secr.findings_empty_filter"' in block
    # existing AI fix flow reused, id coerced to a number
    assert "askFix(${fid}, ${hasStoredFix ? 1 : 0}" in block
    assert "const fid = Number(f.id) || 0;" in block
    # every data-derived string is escaped
    for needle in ("esc(f.message)", "esc(cause)", "esc(st)",
                   "esc(fixText)", "esc(f.rule_id", "esc(locFull)",
                   "esc(f.target_name)", "esc(e.message)"):
        assert needle in block, needle


def test_rescan_button_disabled_without_key_and_polling():
    h = _html()
    block = _sec_block(h)
    assert "function secRescanBtn(" in block
    assert "async function secRescan(" in block
    # contract endpoint, honest server error text (409/401 detail)
    assert "`/scans/${encodeURIComponent(scanId)}/rescan`" in block
    assert '{ method: "POST" }' in block
    # no saved API key -> disabled + visible read-only explanation
    assert "const noKey = !getKey();" in block
    assert 't("secr.rescan_need_key")' in block
    assert "function secRescanNote(" in block
    # per project (latest_scan) and per distinct scan_id in findings
    assert "secRescanBtn(p.latest_scan.id)" in block
    assert "data.scan_ids" in block
    assert "scanIds.map(id => secRescanBtn(id" in block
    # scan id travels via data attribute, not a JS string literal
    assert "this.dataset.secRescan" in block
    # separate polling timer, ~3s, reloads overview+findings at the end
    assert "let secRescanTimer = null" in block
    assert "secRescanTimer = setInterval(" in block
    assert "}, 3000);" in block
    assert "await loadSecurityOverview();" in block
    # the scans-detail pollTimer is untouched by rescan polling
    assert "pollTimer = setInterval" not in block


def test_report_i18n_ar_and_en():
    h = _html()
    for needle in [
            '"secr.dist": "توزيع الثغرات حسب الخطورة"',
            '"secr.dist": "Findings by severity"',
            '"secr.total_findings": "مجموع الثغرات"',
            '"secr.total_targets": "مجموع الأهداف"',
            '"secr.scans_running": "فحوصات جارية"',
            '"secr.scans_waiting": "فحوصات منتظرة"',
            '"secr.open_by_sev": "ثغرات مفتوحة حسب الخطورة"',
            '"secr.tri_fixed": "مُصلح"',
            '"secr.tri_fixed": "Fixed"',
            '"secr.tri_false_positive": "إيجابي كاذب"',
            '"secr.tri_false_positive": "False Positive"',
            '"secr.tri_accepted_risk": "مخاطرة مقبولة"',
            '"secr.tri_in_progress": "قيد الإصلاح"',
            '"secr.tri_open": "مفتوح"',
            '"secr.findings_title": "🔎 تفاصيل الثغرات"',
            '"secr.cause": "سبب الثغرة"',
            '"secr.repro": "إعادة إنتاج آمنة"',
            '"secr.fix": "اقتراح الإصلاح"',
            '"secr.rescan": "🔁 إعادة الفحص بعد الإصلاح"',
            '"secr.rescan": "🔁 Rescan after fixing"',
            '"secr.rescan_need_key": "إعادة الفحص معطّلة',
            '"secr.rescan_need_key": "Rescan is disabled',
            '"secr.fix_no_diff": "لا يوجد diff',
            '"secr.findings_empty": "لا ثغرات']:
        assert needle in h, needle
    # every secr.* key used in JS exists in both dictionaries
    used = {k for k in re.findall(r'"(secr\.[a-z_]+)"', h)
            if not k.endswith("_")}
    used |= {"secr.tri_" + k for k in
             ("open", "in_progress", "fixed", "false_positive",
              "accepted_risk")}
    for key in used:
        assert h.count(f'"{key}":') >= 2, key


def test_report_css_sec_prefixed_and_phone_safe():
    h = _html()
    for needle in (".sec-panels", ".sec-panel", ".sec-donut",
                   ".sec-bars", ".sec-triage-grid", ".sec-finding",
                   ".sec-filters", ".sec-rescan-btn",
                   "minmax(min(320px, 100%), 1fr)",
                   "@media (max-width: 640px)"):
        assert needle in h, needle
    # dark identity kept; no light Helium copy
    assert "--bg: #0a0e14" in h
    assert "--accent: #22d3ee" in h


def test_dashboard_js_syntax():
    h = _html()
    scripts = re.findall(r"<script>(.*?)</script>", h, re.S)
    assert scripts
    node = shutil.which("node")
    if not node:
        # documented fallback: balanced braces per script block
        for src in scripts:
            assert src.count("{") == src.count("}")
        return
    for src in scripts:
        with tempfile.NamedTemporaryFile(
                "w", suffix=".js", encoding="utf-8",
                delete=False) as f:
            f.write(src)
            path = f.name
        try:
            r = subprocess.run([node, "--check", path],
                               capture_output=True, text=True)
            assert r.returncode == 0, r.stderr
        finally:
            os.unlink(path)
