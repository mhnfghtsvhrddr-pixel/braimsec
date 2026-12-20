#!/usr/bin/env python3
"""Reproducible BraimSec ground-truth benchmark.

Runs, on the hand-labeled corpus in ./corpus (see ground-truth.json):
  1. BraimSec full engine — the production scan path
     (scanner/scan_engine.py: semgrep registry rules scoped by language
     + BraimSec custom rule packs + gitleaks).
  2. Raw Semgrep alone — `semgrep --config auto`, same corpus,
     no custom packs, no gitleaks. Same registry rules, so the
     comparison isolates what the extra packs + secret scanning add.

Scoring is file-level: a vulnerable sample is a true positive if the
tool reports >=1 finding in that file; a safe sample with >=1 finding
is a false positive. Metrics per language and overall:
  recall    = TP / (TP + FN)          (detection rate)
  precision = TP / (TP + FP)
  fpr       = FP / (FP + TN)          (false-alarm rate on safe samples)

SCA is not exercised: the corpus has no dependency manifests.
The AI triage layer is reported as configured/skipped from the
environment; without AI_API_URL/AI_API_KEY it does not run and no
before/after AI numbers are produced.

Usage (one command):
    SEMGREP_BIN=... GITLEAKS_BIN=... python3 benchmark/run_ground_truth.py
Writes benchmark/results.json and prints a table.
"""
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


def braimsec_findings():
    """Production engine path: scoped registry + custom packs + gitleaks."""
    import scan_engine
    findings = scan_engine.run_semgrep(CORPUS)
    findings += scan_engine.run_gitleaks(CORPUS)
    return findings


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
        by_file[os.path.basename(f.get("file", ""))].append(f)
    groups = {}
    for lang in ["python", "javascript", "typescript", "all"]:
        subset = [s for s in samples
                  if lang == "all" or s["language"] == lang]
        tp = fp = tn = fn = 0
        missed, false_alarms = [], []
        for s in subset:
            detected = bool(by_file.get(s["file"]))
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

    print("Running BraimSec full engine (production path)...")
    ours = braimsec_findings()
    print("Running raw Semgrep (--config auto) alone...")
    raw = raw_semgrep_findings()

    ours_groups, ours_by_file = score(ours, samples)
    raw_groups, raw_by_file = score(raw, samples)

    results = {
        "date": date.today().isoformat(),
        "corpus": {
            "samples": len(samples),
            "vulnerable": sum(1 for s in samples
                              if s["label"] == "vulnerable"),
            "safe": sum(1 for s in samples if s["label"] == "safe"),
            "by_language": {
                lang: sum(1 for s in samples if s["language"] == lang)
                for lang in ("python", "javascript", "typescript")},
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
        "sca": "not exercised: corpus contains no dependency manifests",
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
            print(f"  {lang:11s} n={g['samples']:2d} TP={g['tp']} "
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
