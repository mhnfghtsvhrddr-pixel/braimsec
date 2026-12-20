"""Scoring math for the ground-truth benchmark (no engines run here)."""
import importlib.util
import json
import os

BASE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "run_ground_truth", os.path.join(BASE, "run_ground_truth.py"))
mod = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(mod)


def test_ground_truth_well_formed():
    gt = json.load(open(os.path.join(BASE, "ground-truth.json")))
    samples = gt["samples"]
    assert len(samples) == 48
    for s in samples:
        assert os.path.exists(os.path.join(BASE, "corpus", s["file"]))
        if s["label"] == "vulnerable":
            assert isinstance(s["sink_line"], int) and s["sink_line"] > 0


def test_score_file_level():
    samples = [
        {"file": "a.py", "language": "python", "label": "vulnerable"},
        {"file": "b.py", "language": "python", "label": "vulnerable"},
        {"file": "c.py", "language": "python", "label": "safe"},
        {"file": "d.py", "language": "python", "label": "safe"},
    ]
    findings = [{"file": "/x/a.py"}, {"file": "/x/c.py"},
                {"file": "/x/c.py"}]
    groups, by_file = mod.score(findings, samples)
    g = groups["all"]
    assert (g["tp"], g["fn"], g["fp"], g["tn"]) == (1, 1, 1, 1)
    assert g["recall"] == 0.5 and g["precision"] == 0.5
    assert g["fpr"] == 0.5
    assert g["missed"] == ["b.py"] and g["false_alarms"] == ["c.py"]
    assert by_file == {"a.py": 1, "c.py": 2}
