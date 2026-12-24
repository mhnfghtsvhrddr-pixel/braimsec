#!/usr/bin/env python3
"""
BraimSec Scan Engine (prototype v0.1.0)
--------------------------------------
Orchestrates Semgrep + gitleaks + OSV-based SCA on a target code directory
and produces a unified SARIF 2.1.0 report.

Usage:
    python3 scan_engine.py /path/to/code -o results.sarif

Env overrides:
    SEMGREP_BIN   path to semgrep binary
    GITLEAKS_BIN  path to gitleaks binary
    BRAIMSEC_TAINT_RULES  path to the custom taint rule pack
                          (default: scanner/rules/braimsec-taint.yaml;
                           empty string disables it)
    BRAIMSEC_FULL_RULES=1 force the full semgrep rule set (disables
                          language scoping; see scanner/rule_scope.py)
    BRAIMSEC_RULE_SCOPING=0 disable language scoping entirely
    (SCA)         see sca.py: OSV_API_URL, OSV_TIMEOUT, SCA_TIMEOUT, SCA_OFFLINE
"""

import argparse
import json
import logging
import os
import subprocess
import sys
import tempfile

from sca import run_sca
from rule_scope import select_rule_configs
from evidence import attach_evidence
from risk import attach_risk

log = logging.getLogger(__name__)

SEMGREP_BIN = os.environ.get("SEMGREP_BIN", "semgrep")
GITLEAKS_BIN = os.environ.get("GITLEAKS_BIN", "gitleaks")
# Engine budgets MUST sum to less than the runner container timeout
# (600s): previously each engine allowed 600s, so semgrep+gitleaks
# could never finish inside the container and every large upload
# burned the full timeout, then retried twice (2026-12-23/24).
SEMGREP_TIMEOUT = int(os.environ.get("BRAIMSEC_SEMGREP_TIMEOUT", "420"))
GITLEAKS_TIMEOUT = int(os.environ.get("BRAIMSEC_GITLEAKS_TIMEOUT", "120"))

# BraimSec custom taint rules (SSRF / file-upload / path-traversal gaps that
# the open-source registry does not cover). Shipped with the engine; loaded
# alongside `--config auto`. Env override for tests: BRAIMSEC_TAINT_RULES=path
# (empty string disables the custom pack).
_TAINT_RULES_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules", "braimsec-taint.yaml")
BRAIMSEC_TAINT_RULES = os.environ.get("BRAIMSEC_TAINT_RULES",
                                      _TAINT_RULES_DEFAULT)

# BraimSec GitHub Actions security rules (script injection / unpinned
# actions / broad permissions in .github/workflows/*.yml). Loaded alongside
# `--config auto` like the taint pack. Env override for tests:
# BRAIMSEC_GHA_RULES=path (empty string disables the pack).
_GHA_RULES_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules", "braimsec-gha.yaml")
BRAIMSEC_GHA_RULES = os.environ.get("BRAIMSEC_GHA_RULES",
                                    _GHA_RULES_DEFAULT)

# BraimSec injection rules (OS command injection / XXE / deserialization /
# SQLi / XSS / JS code injection — the highest-value OWASP Top 10 families).
# Loaded alongside `--config auto` like the other packs. Env override for
# tests: BRAIMSEC_INJECT_RULES=path (empty string disables the pack).
_INJECT_RULES_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules", "braimsec-inject.yaml")
BRAIMSEC_INJECT_RULES = os.environ.get("BRAIMSEC_INJECT_RULES",
                                       _INJECT_RULES_DEFAULT)

# BraimSec Dockerfile rules (root user / remote ADD / :latest / baked-in
# secrets / uncleaned apt cache / sensitive EXPOSE / curl-piped-to-shell).
# Loaded alongside `--config auto` like the other packs. Env override for
# tests: BRAIMSEC_DOCKERFILE_RULES=path (empty string disables the pack).
_DOCKERFILE_RULES_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules",
    "braimsec-dockerfile.yaml")
BRAIMSEC_DOCKERFILE_RULES = os.environ.get("BRAIMSEC_DOCKERFILE_RULES",
                                           _DOCKERFILE_RULES_DEFAULT)

# BraimSec Terraform rules (world-open security groups / public S3 ACLs /
# unencrypted RDS-EBS / disabled RDS backups). Loaded alongside
# `--config auto` like the other packs. Env override for tests:
# BRAIMSEC_TERRAFORM_RULES=path (empty string disables the pack).
_TERRAFORM_RULES_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules",
    "braimsec-terraform.yaml")
BRAIMSEC_TERRAFORM_RULES = os.environ.get("BRAIMSEC_TERRAFORM_RULES",
                                          _TERRAFORM_RULES_DEFAULT)

# BraimSec Kubernetes rules (privileged / host namespaces / run-as-root /
# plaintext env secrets / :latest images / missing resource limits).
# Loaded alongside `--config auto` like the other packs. Env override
# for tests: BRAIMSEC_K8S_RULES=path (empty string disables the pack).
_K8S_RULES_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "rules",
    "braimsec-kubernetes.yaml")
BRAIMSEC_K8S_RULES = os.environ.get("BRAIMSEC_K8S_RULES",
                                    _K8S_RULES_DEFAULT)

ENGINE_NAME = "BraimSec Scanner"
ENGINE_VERSION = "0.1.0"

# Registry audit-pattern rules excluded because BraimSec taint rules cover
# the same families with sanitizers, and these fire on hardened code
# (benchmark 2026-12-21: escaped XSS, basename-confined paths, allowlisted
# SSRF, parameterized queries all flagged). Each exclusion has a taint
# replacement in braimsec-inject.yaml / braimsec-taint.yaml:
# - direct-response-write / raw-html-format / raw-html-concat /
#   directly-returned-format-string -> inject.js-xss-response,
#   inject.py-xss-response (escape sanitizers)
# - path-join-resolve-traversal (x2) -> inject.js-path-traversal
#   (path.basename sanitizer)
# - python ssrf registry rules (x2) -> taint.ssrf-requests/urllib
#   (allowlist-guard sanitizer)
# - eval-detected (python audit) -> inject.python-code-eval (taint only;
#   eval of the developer's own startup file is not remotely triggerable)
# - express-check-csurf-middleware-usage: note-severity, fires on any
#   Express app without csurf middleware regardless of auth or
#   state-changing routes — hardening advice, not a finding.
# Env override for tests: BRAIMSEC_EXCLUDE_RULES=comma,separated,ids
# (empty string disables exclusions).
_DEFAULT_EXCLUDED_RULES = (
    "javascript.express.security.audit.express-check-csurf-middleware-usage.express-check-csurf-middleware-usage",
    "javascript.express.security.audit.xss.direct-response-write.direct-response-write",
    "javascript.express.security.injection.raw-html-format.raw-html-format",
    "javascript.express.security.audit.express-path-join-resolve-traversal.express-path-join-resolve-traversal",
    "javascript.lang.security.audit.path-traversal.path-join-resolve-traversal.path-join-resolve-traversal",
    "python.flask.security.audit.directly-returned-format-string.directly-returned-format-string",
    "python.django.security.injection.raw-html-format.raw-html-format",
    "python.flask.security.injection.raw-html-concat.raw-html-format",
    "python.django.security.injection.ssrf.ssrf-injection-requests.ssrf-injection-requests",
    "python.flask.security.injection.ssrf-requests.ssrf-requests",
    "python.lang.security.audit.eval-detected.eval-detected",
)


def excluded_rules():
    env = os.environ.get("BRAIMSEC_EXCLUDE_RULES")
    if env is None:
        return list(_DEFAULT_EXCLUDED_RULES)
    return [r.strip() for r in env.split(",") if r.strip()]


# Gitleaks config: default rules + allowlist for obvious placeholders /
# test fixtures (scanner/gitleaks.toml). Env override for tests:
# BRAIMSEC_GITLEAKS_CONFIG=path (empty string disables the config).
_GITLEAKS_CONFIG_DEFAULT = os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "gitleaks.toml")
BRAIMSEC_GITLEAKS_CONFIG = os.environ.get("BRAIMSEC_GITLEAKS_CONFIG",
                                          _GITLEAKS_CONFIG_DEFAULT)

SEMGREP_SEVERITY = {"ERROR": "error", "WARNING": "warning", "INFO": "note"}


def normalize_severity(semgrep_severity, metadata=None):
    """Semgrep severity + rule metadata -> BraimSec severity band.

    Bands: error (critical) / warning (high) / medium / note (low).
    Semgrep has only ERROR/WARNING/INFO, which used to make the
    "medium" band unreachable: every WARNING folded to "high" in the
    API, including pure-hygiene rules. A WARNING whose rule metadata
    declares impact MEDIUM or LOW (mutable tags, missing limits,
    unpinned actions, disabled backups — real, but not directly
    exploitable) is now honestly "medium". WARNING with impact HIGH
    or no impact metadata stays "warning" (conservative: unknown
    impact is never downgraded). ERROR is always "error".
    """
    sev = SEMGREP_SEVERITY.get(semgrep_severity, "warning")
    if sev == "warning":
        impact = str((metadata or {}).get("impact") or "").upper()
        if impact in ("MEDIUM", "LOW"):
            return "medium"
    return sev


def _custom_pack_specs():
    """(name, path, languages) for each BraimSec custom rule pack.

    Read from the module constants at call time (not import time) so
    tests can monkeypatch individual packs. Languages are the semgrep
    language names the pack's rules target (verified from each pack's
    `languages:` fields, 2026-10-02).
    """
    return [
        ("taint", BRAIMSEC_TAINT_RULES, {"python"}),
        ("gha", BRAIMSEC_GHA_RULES, {"yaml"}),
        ("inject", BRAIMSEC_INJECT_RULES,
         {"python", "javascript", "typescript"}),
        ("dockerfile", BRAIMSEC_DOCKERFILE_RULES, {"dockerfile"}),
        ("terraform", BRAIMSEC_TERRAFORM_RULES, {"terraform"}),
        ("kubernetes", BRAIMSEC_K8S_RULES, {"yaml"}),
    ]


class EngineError(RuntimeError):
    """A scanner binary is missing or timed out.

    Raised instead of sys.exit() so the engine is safe to embed in a
    long-lived process (the API server): a SystemExit inside a background
    task would hang the request instead of failing the scan cleanly.
    """

    def __init__(self, message, exit_code=2):
        super().__init__(message)
        self.exit_code = exit_code


def _run(cmd, timeout=600):
    """Run a command, never raise on non-zero exit (scanners signal findings)."""
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    except FileNotFoundError:
        raise EngineError(f"binary not found: {cmd[0]}", exit_code=2)
    except subprocess.TimeoutExpired:
        raise EngineError(f"timed out: {' '.join(cmd)}", exit_code=3)


def run_semgrep(target, scope=None, base_configs=None):
    """Run Semgrep and return normalized findings.

    scope: optional list of absolute file paths to scan instead of the whole
    target directory (incremental scans). None = full target.

    base_configs: configs replacing the default ``auto`` registry lookup
    (which needs the network). Used by the sandboxed scan runner, whose
    image vendors a pinned ruleset snapshot at build time. None = ["auto"].
    Both the base configs and the custom packs are narrowed to the
    target's detected languages (see scanner/rule_scope.py); pass
    BRAIMSEC_FULL_RULES=1 to force the full rule set.
    """
    if scope is not None and len(scope) == 0:
        return []  # incremental scan with no changed files: nothing to do
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out_path = f.name
    raw_base = base_configs if base_configs is not None else ["auto"]
    base, packs = select_rule_configs(raw_base, _custom_pack_specs(),
                                      target, scope)
    cmd = [SEMGREP_BIN]
    for cfg in base:
        cmd += ["--config", cfg]
    for _pack_name, pack_path in packs:
        cmd += ["--config", pack_path]
    for rule_id in excluded_rules():
        cmd += ["--exclude-rule", rule_id]
    targets = list(scope) if scope is not None else [target]
    for _d in ("node_modules", ".venv", "venv", "__pycache__", ".git"):
        cmd += ["--exclude", _d]
    # Parallel file scanning: semgrep defaults to 1 job in some builds;
    # use all container CPUs (capped by --cpus). Env override for tests.
    # Capped at 2: the sandbox gets --cpus 2, and jobs=4 measured
    # SLOWER than default on this repo (15.0s -> 18.5s; jobs=2: 12.7s).
    jobs = os.environ.get("BRAIMSEC_SEMGREP_JOBS") or str(
        min(2, os.cpu_count() or 1))
    cmd += ["--jobs", jobs, "--json", "-o", out_path] + targets
    try:
        proc = _run(cmd, timeout=SEMGREP_TIMEOUT)
        try:
            with open(out_path) as f:
                data = json.load(f)
        except (json.JSONDecodeError, FileNotFoundError) as e:
            # Fail closed: semgrep always writes valid JSON on success
            # (verified: rc=0 on a clean target writes a full report).
            # A missing/corrupt report means the engine malfunctioned —
            # it must never masquerade as a clean scan.
            raise EngineError(
                f"semgrep produced no parseable report "
                f"(rc={proc.returncode}): {e}",
                exit_code=4,
            )
        if proc.returncode != 0 and not data.get("results"):
            # Fail closed: a crashed semgrep must never look like a clean
            # scan. (A non-zero exit WITH parseable findings is still
            # honored; only an engine that died without results raises.)
            raise EngineError(
                f"semgrep exited {proc.returncode} without results: "
                f"{(proc.stderr or '')[-500:]}",
                exit_code=4,
            )
    finally:
        if os.path.exists(out_path):
            os.unlink(out_path)

    findings = []
    for r in data.get("results", []):
        extra = r.get("extra", {}) or {}
        finding = {
            "tool": "semgrep",
            "rule_id": r.get("check_id", "unknown"),
            "severity": normalize_severity(extra.get("severity"),
                                           extra.get("metadata")),
            "message": extra.get("message", "").strip(),
            "file": r.get("path", ""),
            "line": r.get("start", {}).get("line", 1),
            "end_line": (r.get("end") or {}).get(
                "line", r.get("start", {}).get("line", 1)),
            "col": r.get("start", {}).get("col", 1),
        }
        # Limited, secret-masked evidence excerpt + transparent risk
        # ranking, attached at the engine so every consumer (API,
        # reports, SARIF, dashboard) sees the same values.
        attach_evidence(finding, target)
        attach_risk(finding)
        findings.append(finding)
    return findings


def run_gitleaks(target, scope=None):
    """Run gitleaks and return normalized findings.

    scope: optional list of absolute file paths to scan instead of the whole
    target directory (incremental scans). None = full target.
    """
    if scope is not None and len(scope) == 0:
        return []  # incremental scan with no changed files: nothing to do
    targets = list(scope) if scope is not None else [target]
    findings = []
    for t in targets:
        findings.extend(_run_gitleaks_one(t))
    for f in findings:
        attach_evidence(f, target)
        attach_risk(f)
    return findings


def _run_gitleaks_one(target):
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out_path = f.name
    try:
        # gitleaks exits 1 when leaks are found -> handled by _run
        cmd = [GITLEAKS_BIN, "detect", "--source", target, "--no-git",
               "--report-format", "json", "--report-path", out_path]
        if BRAIMSEC_GITLEAKS_CONFIG and os.path.isfile(
                BRAIMSEC_GITLEAKS_CONFIG):
            cmd += ["--config", BRAIMSEC_GITLEAKS_CONFIG]
        _run(cmd, timeout=GITLEAKS_TIMEOUT)
        try:
            with open(out_path) as f:
                data = json.load(f)
        except (json.JSONDecodeError, FileNotFoundError) as e:
            # Fail closed: gitleaks always writes valid JSON on success
            # (verified: rc=0 on a clean target writes `[]`).
            # A missing/corrupt report means the engine malfunctioned —
            # it must never masquerade as a clean scan.
            raise EngineError(
                f"gitleaks produced no parseable report: {e}",
                exit_code=4,
            )
    finally:
        if os.path.exists(out_path):
            os.unlink(out_path)

    findings = []
    for r in data or []:
        findings.append({
            "tool": "gitleaks",
            "rule_id": r.get("RuleID", "secret"),
            "severity": "error",  # leaked secrets are critical by default
            "message": f"Possible secret: {r.get('Description', r.get('RuleID', ''))}",
            "file": r.get("File", ""),
            "line": r.get("StartLine", 1),
            "end_line": r.get("EndLine", r.get("StartLine", 1)),
            "col": r.get("StartColumn", 1),
        })
    return findings


def run_engines_parallel(calls):
    """Run independent engine callables concurrently, findings in order.

    Engines are subprocess/network bound, so threads give real speedup
    (2026-12-24: sequential semgrep+gitleaks+SCA wasted most of the
    container budget). First exception in call order propagates —
    fail-closed semantics unchanged.
    """
    from concurrent.futures import ThreadPoolExecutor
    if len(calls) == 1:
        return list(calls[0]())
    with ThreadPoolExecutor(max_workers=len(calls)) as ex:
        futures = [ex.submit(c) for c in calls]
        out = []
        for fut in futures:
            out.extend(fut.result())
        return out


def to_sarif(findings):
    """Convert normalized findings to SARIF 2.1.0."""
    rules = {}
    results = []
    for f in findings:
        rule_id = f"{f['tool']}/{f['rule_id']}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f["rule_id"],
                "shortDescription": {"text": f["message"][:200]},
            }
        # SARIF levels are error/warning/note/none only: the BraimSec
        # "medium" band exports as "warning" (never silently dropped).
        level = f["severity"] if f["severity"] in (
            "error", "warning", "note") else "warning"
        region = {
            "startLine": f["line"],
            "startColumn": f.get("col", 1),
        }
        if f.get("end_line"):
            region["endLine"] = f["end_line"]
        if f.get("snippet"):
            # Already secret-masked at extraction (scanner/evidence.py).
            region["snippet"] = {"text": f["snippet"]}
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f["message"]},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f["file"]},
                    "region": region,
                }
            }],
            "properties": {"braimsec_severity": f["severity"],
                           **({"braimsec_risk": f["risk"]}
                              if isinstance(f.get("risk"), dict) else {})},
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": ENGINE_NAME,
                    "version": ENGINE_VERSION,
                    "rules": list(rules.values()),
                }
            },
            "results": results,
        }],
    }


def print_summary(findings):
    counts = {}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    print(f"\n{'=' * 50}")
    print(f"  {ENGINE_NAME} v{ENGINE_VERSION} — scan complete")
    print(f"{'=' * 50}")
    print(f"  Total findings: {len(findings)}")
    for sev in ("error", "warning", "medium", "note"):
        if sev in counts:
            print(f"    {sev}: {counts[sev]}")
    print(f"{'=' * 50}\n")
    for f in findings:
        print(f"[{f['severity'].upper():7}] {f['tool']}/{f['rule_id']}")
        print(f"         {f['file']}:{f['line']}")
    print()


def main():
    parser = argparse.ArgumentParser(description="BraimSec Scan Engine")
    parser.add_argument("target", help="directory of code to scan")
    parser.add_argument("-o", "--output", default="results.sarif",
                        help="SARIF output path (default: results.sarif)")
    args = parser.parse_args()

    if not os.path.isdir(args.target):
        print(f"ERROR: not a directory: {args.target}", file=sys.stderr)
        sys.exit(2)

    print(f"[*] Scanning {args.target} with Semgrep...", flush=True)
    try:
        findings = run_semgrep(args.target)
        print(f"[*] Scanning {args.target} with gitleaks...", flush=True)
        findings += run_gitleaks(args.target)
        print(f"[*] Scanning dependencies with OSV (SCA)...", flush=True)
        findings += run_sca(args.target)
    except EngineError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(e.exit_code)

    sarif = to_sarif(findings)
    with open(args.output, "w") as f:
        json.dump(sarif, f, indent=2, ensure_ascii=False)

    print_summary(findings)
    print(f"[+] SARIF report written to {args.output}")


if __name__ == "__main__":
    main()
