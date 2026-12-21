"""Precision wiring: excluded registry audit rules + gitleaks allowlist.

Benchmark-driven 2026-12-21: registry audit-pattern rules flagged
hardened code (escaped XSS, basename paths, allowlisted SSRF) while
BraimSec taint rules cover those families with sanitizers. These tests
pin the exclusion list and the gitleaks placeholder allowlist so neither
silently regresses.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import scan_engine  # noqa: E402


def _capture_cmd(monkeypatch, fn):
    captured = {}

    def fake_run(cmd, timeout=600):
        captured["cmd"] = cmd
        # write a valid empty report where the engine expects it
        for flag in ("-o", "--report-path"):
            if flag in cmd:
                with open(cmd[cmd.index(flag) + 1], "w") as f:
                    json.dump({"results": []} if flag == "-o" else [], f)

        class P:
            returncode = 0
            stderr = ""
        return P()

    monkeypatch.setattr(scan_engine, "_run", fake_run)
    fn()
    return captured["cmd"]


def test_semgrep_excludes_noisy_audit_rules(monkeypatch, tmp_path):
    monkeypatch.delenv("BRAIMSEC_EXCLUDE_RULES", raising=False)
    cmd = _capture_cmd(
        monkeypatch,
        lambda: scan_engine.run_semgrep(str(tmp_path),
                                        base_configs=["auto"]))
    excluded = [cmd[i + 1] for i, a in enumerate(cmd)
                if a == "--exclude-rule"]
    assert excluded == scan_engine.excluded_rules()
    assert any("direct-response-write" in r for r in excluded)
    assert any("express-check-csurf" in r for r in excluded)
    assert any("eval-detected" in r for r in excluded)


def test_exclusions_can_be_disabled(monkeypatch, tmp_path):
    monkeypatch.setenv("BRAIMSEC_EXCLUDE_RULES", "")
    cmd = _capture_cmd(
        monkeypatch,
        lambda: scan_engine.run_semgrep(str(tmp_path),
                                        base_configs=["auto"]))
    assert "--exclude-rule" not in cmd


def test_gitleaks_uses_allowlist_config(monkeypatch, tmp_path):
    cmd = _capture_cmd(
        monkeypatch, lambda: scan_engine.run_gitleaks(str(tmp_path)))
    assert "--config" in cmd
    cfg = cmd[cmd.index("--config") + 1]
    assert os.path.isfile(cfg)
    text = open(cfg).read()
    assert "useDefault = true" in text
    assert "changeme" in text
    # never allowlist a provider key format
    assert "AKIA" not in text and "ghp_" not in text
