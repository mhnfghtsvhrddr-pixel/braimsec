#!/usr/bin/env python3
"""Reproducible BraimSec ground-truth benchmark.

Runs, on the hand-labeled corpus in ./corpus (see ground-truth.json):
  1. BraimSec full engine — the production scan path
     (scanner/scan_engine.py: semgrep registry rules scoped by language
     + BraimSec custom rule packs + gitleaks) plus SCA
     (scanner/sca.py: dependency manifests checked against OSV).
  2. Raw Semgrep alone — `semgrep --config auto`, same corpus,
     no custom packs, no gitleaks, no SCA. Same registry rules, so the
     comparison isolates what the extra packs + secret scanning + SCA
     add. (Raw Semgrep is therefore expected to miss most of the
     "secrets" and "sca" groups by construction.)

Corpus groups (the `language` field): python / javascript / typescript
code samples, "secrets" (fake-format credentials vs placeholder traps,
detected by gitleaks), "sca" (one pinned dependency manifest per
sample under corpus/sca/<name>/, detected via OSV), and IaC samples
(dockerfile / terraform / yaml GitHub Actions / kubernetes, under
corpus/docker/, corpus/tf/, corpus/gha/, corpus/k8s/). Kubernetes
samples are vuln/hardened Deployment pairs (privileged, hostNetwork,
run-as-root, plaintext env secret, :latest tag, missing limits). Sample paths in ground-truth.json are
relative to corpus/; findings are normalized to corpus-relative paths
before scoring, so same-named files in different subdirectories
(e.g. several requirements.txt) never collide.

Scoring is file-level: a vulnerable sample is a true positive if the
tool reports >=1 finding in that file; a safe sample with >=1 finding
is a false positive. Metrics per group and overall:
  recall    = TP / (TP + FN)          (detection rate)
  precision = TP / (TP + FP)
  fpr       = FP / (FP + TN)          (false-alarm rate on safe samples)

SCA needs network access to OSV. scanner/sca.py is fail-soft (it
returns [] and warns on stderr instead of raising), so this runner
captures its stderr: if SCA is offline (SCA_OFFLINE=1), raises, or
warns about a failed OSV query, the run records that status honestly
in results.json and EXCLUDES the sca samples from scoring for both
tools — otherwise a network outage would masquerade as missed
detections (FN) / free true negatives. Safe SCA versions were verified
advisory-free against OSV when the corpus was built; a future advisory
against a "safe" pin will show up as a false alarm and the pin should
be bumped, not the label flipped.

The AI triage layer is reported as configured/skipped from the
environment; without AI_API_URL/AI_API_KEY it does not run and no
before/after AI numbers are produced.

Usage (one command):
    SEMGREP_BIN=... GITLEAKS_BIN=... python3 benchmark/run_ground_truth.py
Writes benchmark/results.json and prints a table.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
from collections import defaultdict
from datetime import date

BASE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(BASE)
CORPUS = os.path.join(BASE, "corpus")
sys.path.insert(0, os.path.join(REPO, "scanner"))
sys.path.insert(0, os.path.join(REPO, "ai"))


def tool_version(cmd, args):
    try:
        r = subprocess.run([cmd] + args, capture_output=True, text=True,
                           timeout=60)
        out = (r.stdout or r.stderr).strip().splitlines()
        return out[0].strip() if out else "unknown"
    except Exception as e:  # noqa: BLE001 - report, never fabricate
        return f"unavailable ({e})"


def normalize_path(path):
    """Corpus-relative path for a finding, whatever form the tool used.

    Semgrep/gitleaks report paths under the absolute CORPUS target;
    SCA already reports corpus-relative paths. Absolute paths outside
    the corpus are kept as-is (they match no sample).
    """
    if not path:
        return ""
    if os.path.isabs(path):
        rel = os.path.relpath(path, CORPUS)
        if rel == ".." or rel.startswith(".." + os.sep):
            return path
        return rel
    return os.path.normpath(path)


def sca_findings():
    """SCA findings + honest status. Never raises.

    Returns (findings, status) where status["status"] is "ok" only if
    OSV was actually queried without warnings; anything else means the
    sca samples must be excluded from scoring (see module docstring).
    """
    if os.environ.get("SCA_OFFLINE") == "1":
        return [], {"status": "offline",
                    "note": "SCA_OFFLINE=1; OSV not queried, sca samples "
                            "excluded from scoring"}
    import sca
    stderr = io.StringIO()
    try:
        with contextlib.redirect_stderr(stderr):
            findings = sca.run_sca(CORPUS)
    except Exception as e:  # noqa: BLE001 - record, don't crash the run
        return [], {"status": "failed",
                    "note": f"run_sca raised {e!r}; sca samples "
                            "excluded from scoring"}
    warnings = [ln for ln in stderr.getvalue().splitlines()
                if "[sca] WARN" in ln]
    # A failed OSV batch / exhausted budget loses whole chunks,
    # indistinguishable from "clean" -> exclude sca samples. A single
    # detail-fetch failure only omits that one advisory; the rest of
    # the SCA result is still scored, with the warning recorded.
    fatal = [w for w in warnings
             if "batch failed" in w or "time budget" in w]
    if fatal:
        return findings, {"status": "degraded",
                          "note": "OSV query incomplete "
                                  f"({fatal[0]}); sca samples "
                                  "excluded from scoring",
                          "warnings": warnings}
    if warnings:
        return findings, {"status": "partial",
                          "note": "OSV queried; some advisory details "
                                  "could not be fetched and were omitted "
                                  "(scored on returned findings)",
                          "warnings": warnings}
    return findings, {"status": "ok",
                      "note": "OSV queried via scanner/sca.py run_sca"}


def braimsec_findings():
    """Production engine path: scoped registry + custom packs + gitleaks
    + SCA. Returns (findings, sca_status)."""
    import scan_engine
    findings = scan_engine.run_semgrep(CORPUS)
    findings += scan_engine.run_gitleaks(CORPUS)
    sca_found, status = sca_findings()
    findings += sca_found
    status["findings"] = len(sca_found)
    return findings, status


def raw_semgrep_findings():
    """Raw Semgrep alone: registry rules only, no packs, no gitleaks."""
    import scan_engine
    import tempfile
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        out_path = f.name
    try:
        proc = subprocess.run(
            [scan_engine.SEMGREP_BIN, "--config", "auto",
             "--json", "-o", out_path, CORPUS],
            capture_output=True, text=True, timeout=900)
        with open(out_path) as f:
            data = json.load(f)
        if proc.returncode != 0 and not data.get("results"):
            raise RuntimeError(
                f"semgrep exited {proc.returncode}: {proc.stderr[-500:]}")
    finally:
        if os.path.exists(out_path):
            os.unlink(out_path)
    return [{"tool": "semgrep", "rule_id": r.get("check_id", "unknown"),
             "file": r.get("path", ""),
             "line": r.get("start", {}).get("line", 1)}
            for r in data.get("results", [])]


def score(findings, samples):
    by_file = defaultdict(list)
    for f in findings:
        by_file[normalize_path(f.get("file", ""))].append(f)
    groups = {}
    languages = sorted({s["language"] for s in samples})
    for lang in languages + ["all"]:
        subset = [s for s in samples
                  if lang == "all" or s["language"] == lang]
        tp = fp = tn = fn = 0
        missed, false_alarms = [], []
        for s in subset:
            detected = bool(by_file.get(normalize_path(s["file"])))
            if s["label"] == "vulnerable" and detected:
                tp += 1
            elif s["label"] == "vulnerable":
                fn += 1
                missed.append(s["file"])
            elif detected:
                fp += 1
                false_alarms.append(s["file"])
            else:
                tn += 1
        groups[lang] = {
            "samples": len(subset), "tp": tp, "fp": fp, "tn": tn, "fn": fn,
            "recall": round(tp / (tp + fn), 3) if (tp + fn) else None,
            "precision": round(tp / (tp + fp), 3) if (tp + fp) else None,
            "fpr": round(fp / (fp + tn), 3) if (fp + tn) else None,
            "missed": missed, "false_alarms": false_alarms,
        }
    return groups, {k: len(v) for k, v in sorted(by_file.items())}


def main():
    import scan_engine
    gt = json.load(open(os.path.join(BASE, "ground-truth.json")))
    samples = gt["samples"]

    ai_configured = bool(os.environ.get("AI_API_URL")
                         and os.environ.get("AI_API_KEY"))

    print("Running BraimSec full engine (production path + SCA)...")
    ours, sca_status = braimsec_findings()
    print(f"SCA status: {sca_status['status']} "
          f"({sca_status.get('findings', 0)} findings)")
    print("Running raw Semgrep (--config auto) alone...")
    raw = raw_semgrep_findings()

    # If SCA could not actually query OSV, its samples are unscorable:
    # exclude them for BOTH tools so the comparison stays apples-to-apples.
    scored = samples
    if sca_status["status"] not in ("ok", "partial"):
        scored = [s for s in samples if s["language"] != "sca"]
        sca_status["excluded_samples"] = len(samples) - len(scored)
        print(f"WARNING: {sca_status['note']}")

    ours_groups, ours_by_file = score(ours, scored)
    raw_groups, raw_by_file = score(raw, scored)

    results = {
        "date": date.today().isoformat(),
        "corpus": {
            "samples": len(samples),
            "scored_samples": len(scored),
            "vulnerable": sum(1 for s in samples
                              if s["label"] == "vulnerable"),
            "safe": sum(1 for s in samples if s["label"] == "safe"),
            "by_language": {
                lang: sum(1 for s in samples if s["language"] == lang)
                for lang in sorted({s["language"] for s in samples})},
        },
        "versions": {
            "semgrep": tool_version(scan_engine.SEMGREP_BIN, ["--version"]),
            "gitleaks": tool_version(scan_engine.GITLEAKS_BIN, ["version"]),
            "python": sys.version.split()[0],
            "braimsec_engine": scan_engine.ENGINE_VERSION,
        },
        "ai_triage": {
            "configured": ai_configured,
            "note": ("AI triage ran" if ai_configured else
                     "AI triage layer not configured in this run "
                     "(no AI_API_URL/AI_API_KEY); no before/after AI "
                     "numbers are claimed."),
        },
        "sca": sca_status,
        "braimsec": {"findings_total": len(ours),
                     "findings_by_file": ours_by_file,
                     "groups": ours_groups},
        "raw_semgrep": {"findings_total": len(raw),
                        "findings_by_file": raw_by_file,
                        "groups": raw_groups},
    }
    with open(os.path.join(BASE, "results.json"), "w") as f:
        json.dump(results, f, indent=2, ensure_ascii=False)

    for name, groups in (("BraimSec full engine", ours_groups),
                         ("Raw Semgrep alone", raw_groups)):
        print(f"\n{name}")
        for lang, g in groups.items():
            print(f"  {lang:12s} n={g['samples']:2d} TP={g['tp']} "
                  f"FP={g['fp']} TN={g['tn']} FN={g['fn']} "
                  f"recall={g['recall']} precision={g['precision']} "
                  f"fpr={g['fpr']}")
            if g["missed"]:
                print(f"    missed: {g['missed']}")
            if g["false_alarms"]:
                print(f"    false_alarms: {g['false_alarms']}")
    print(f"\nVersions: {results['versions']}")
    print(f"AI triage configured: {ai_configured}")
    print("Wrote benchmark/results.json")


if __name__ == "__main__":
    main()
