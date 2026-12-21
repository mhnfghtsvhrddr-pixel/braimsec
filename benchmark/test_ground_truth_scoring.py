"""Scoring math for the ground-truth benchmark (no engines run here)."""
import importlib.util
import json
import os

BASE = os.path.dirname(os.path.abspath(__file__))
CORPUS = os.path.join(BASE, "corpus")
_spec = importlib.util.spec_from_file_location(
    "run_ground_truth", os.path.join(BASE, "run_ground_truth.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def test_ground_truth_well_formed():
    gt = json.load(open(os.path.join(BASE, "ground-truth.json")))
    samples = gt["samples"]
    # Corpus only grows; 48 was the original flat python/js/ts set.
    assert len(samples) >= 48
    files = [s["file"] for s in samples]
    assert len(files) == len(set(files)), "duplicate sample paths"
    for s in samples:
        path = os.path.join(CORPUS, s["file"])
        assert os.path.exists(path), s["file"]
        assert s["label"] in ("vulnerable", "safe")
        if s["label"] == "vulnerable":
            assert isinstance(s["sink_line"], int) and s["sink_line"] > 0
            with open(path) as f:
                assert s["sink_line"] <= len(f.readlines()), s["file"]
        else:
            assert s["sink_line"] is None
    # Groups the expanded corpus exists to exercise.
    languages = {s["language"] for s in samples}
    assert {"python", "javascript", "typescript", "secrets", "sca",
            "dockerfile", "terraform", "yaml"} <= languages


def test_corpus_has_no_live_stripe_key_literal():
    # GitHub secret-scanning push protection rejects this literal even
    # in fixtures; secret samples must use other formats. Built by
    # concatenation so this test file itself stays clean.
    needle = "sk_" + "live_"
    for root, _dirs, names in os.walk(CORPUS):
        for name in names:
            with open(os.path.join(root, name),
                      errors="replace") as f:
                assert needle not in f.read(), os.path.join(root, name)


def test_score_file_level():
    samples = [
        {"file": "a.py", "language": "python", "label": "vulnerable"},
        {"file": "b.py", "language": "python", "label": "vulnerable"},
        {"file": "c.py", "language": "python", "label": "safe"},
        {"file": "d.py", "language": "python", "label": "safe"},
        {"file": "sca/vuln_x/requirements.txt", "language": "sca",
         "label": "vulnerable"},
        {"file": "sca/safe_x/requirements.txt", "language": "sca",
         "label": "safe"},
    ]
    findings = [
        {"file": os.path.join(mod.CORPUS, "a.py")},        # absolute
        {"file": os.path.join(mod.CORPUS, "c.py")},
        {"file": os.path.join(mod.CORPUS, "c.py")},
        {"file": "sca/vuln_x/requirements.txt"},           # SCA-relative
    ]
    groups, by_file = mod.score(findings, samples)
    g = groups["all"]
    assert (g["tp"], g["fn"], g["fp"], g["tn"]) == (2, 1, 1, 2)
    assert g["recall"] == round(2 / 3, 3) and g["precision"] == round(2 / 3, 3)
    assert g["fpr"] == round(1 / 3, 3)
    assert g["missed"] == ["b.py"] and g["false_alarms"] == ["c.py"]
    # Keys are corpus-relative paths: same-named manifests in different
    # subdirectories must not collide.
    assert by_file == {"a.py": 1, "c.py": 2,
                       "sca/vuln_x/requirements.txt": 1}
    # Groups are dynamic from the languages present, "all" last.
    assert list(groups) == ["python", "sca", "all"]
    assert groups["sca"]["tp"] == 1 and groups["sca"]["tn"] == 1


def test_normalize_path():
    assert mod.normalize_path(
        os.path.join(mod.CORPUS, "sca/x/requirements.txt")
    ) == os.path.join("sca", "x", "requirements.txt")
    assert mod.normalize_path("sca/x/requirements.txt") == os.path.join(
        "sca", "x", "requirements.txt")
    assert mod.normalize_path("") == ""
    outside = os.path.join(os.path.dirname(mod.CORPUS), "elsewhere.py")
    assert mod.normalize_path(outside) == outside
