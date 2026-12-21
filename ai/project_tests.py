"""Project-test verification for AI fix suggestions — allowlisted only.

A patch that silences the scanner can still break the project. This
module runs the project's *own* tests against the patched tree, under
strict rules because the project (and its test code) is untrusted:

Allowlist (detection is ours; the command line is fixed by us):
  - ``pytest``: a Python project with tests (``tests/`` dir, or
    ``test_*.py`` / ``*_test.py`` files, or pytest config). Command is
    always ``python -m pytest -q -p no:cacheprovider`` — a custom
    test command from pyproject/Makefile/CI config is NEVER read or
    executed (that would be arbitrary shell from untrusted config).
  - ``npm test``: ``package.json`` with a ``scripts.test`` entry.
    The script body is project code by definition, so this kind runs
    ONLY inside the Docker sandbox, never on the host.

Execution (fail-closed):
  - Default: Docker sandbox with the same hardening as the scan
    runner (``--network none --cap-drop ALL --security-opt
    no-new-privileges --pids-limit --memory --cpus``, read-only
    rootfs + tmpfs /tmp). The patched copy is mounted at /work.
    Images: ``BRAIMSEC_TEST_PY_IMAGE`` / ``BRAIMSEC_TEST_NODE_IMAGE``.
  - No Docker -> ``status="not_run"`` with the reason. We never fall
    back to running untrusted tests on the host silently.
  - Host execution exists ONLY behind the explicit operator opt-in
    ``BRAIMSEC_ALLOW_LOCAL_TESTS=1`` (for our own trusted repo / CI),
    still with fixed argv (no shell), scrubbed environment, timeout,
    and POSIX resource limits. ``npm test`` is refused on the host
    even then (arbitrary script body).

The patched tree is a bounded copy (file count / total bytes caps,
``.git``/``node_modules``/venvs excluded — so npm projects without
vendored deps will honestly report failure/not_run rather than a
fabricated pass). Output is truncated and secret-masked before it
can reach a report. Verdicts are honest: passed / failed / timeout /
not_run / error — never a guessed pass.
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time

try:  # secret masking for test output (scanner/evidence.py)
    sys.path.insert(0, os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "..", "scanner"))
    from evidence import mask_secrets as _mask
except Exception:  # noqa: BLE001
    def _mask(text):
        return text

MAX_FILES = 5000
MAX_BYTES = 64 * 1024 * 1024
OUTPUT_TAIL_CHARS = 4000
DEFAULT_TIMEOUT = 180
_SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv",
              ".tox", "dist", "build", ".next", "target"}

PY_IMAGE = os.environ.get("BRAIMSEC_TEST_PY_IMAGE", "python:3.12-slim")
NODE_IMAGE = os.environ.get("BRAIMSEC_TEST_NODE_IMAGE", "node:20-slim")
DOCKER_BIN = os.environ.get("BRAIMSEC_DOCKER_BIN", "docker")


def detect_project_tests(project_dir):
    """-> {"kind": "pytest"|"npm", "evidence": str} or None.

    Detection only — reads file *names* and package.json's test-script
    presence. The command that will run is fixed by this module.
    """
    if not project_dir or not os.path.isdir(project_dir):
        return None
    pkg = os.path.join(project_dir, "package.json")
    if os.path.isfile(pkg):
        try:
            with open(pkg, encoding="utf-8") as f:
                scripts = (json.load(f) or {}).get("scripts") or {}
        except (OSError, ValueError):
            scripts = {}
        test_script = scripts.get("test")
        if isinstance(test_script, str) and test_script.strip() \
                and "no test specified" not in test_script:
            return {"kind": "npm",
                    "evidence": "package.json scripts.test present"}
    has_pytest_config = any(
        os.path.isfile(os.path.join(project_dir, name))
        for name in ("pytest.ini", "pyproject.toml", "setup.cfg",
                     "tox.ini", "conftest.py"))
    test_files = 0
    for root, dirs, files in os.walk(project_dir):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        depth = os.path.relpath(root, project_dir).count(os.sep)
        if depth > 4:
            dirs[:] = []
            continue
        for name in files:
            if (name.startswith("test_") or name.endswith("_test.py")) \
                    and name.endswith(".py"):
                test_files += 1
    if test_files:
        return {"kind": "pytest",
                "evidence": f"{test_files} pytest-style test file(s)"}
    if has_pytest_config and os.path.isdir(
            os.path.join(project_dir, "tests")):
        return {"kind": "pytest",
                "evidence": "pytest config + tests/ directory"}
    return None


def _copy_tree(src, dst):
    """Bounded copy; raises ValueError when caps are exceeded."""
    count = total = 0
    for root, dirs, files in os.walk(src):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        rel = os.path.relpath(root, src)
        out_root = dst if rel == "." else os.path.join(dst, rel)
        os.makedirs(out_root, exist_ok=True)
        for name in files:
            sp = os.path.join(root, name)
            if os.path.islink(sp) or not os.path.isfile(sp):
                continue  # never follow links out of the tree
            count += 1
            total += os.path.getsize(sp)
            if count > MAX_FILES or total > MAX_BYTES:
                raise ValueError(
                    f"project too large to sandbox-copy "
                    f"(>{MAX_FILES} files or >{MAX_BYTES // 1048576}MiB)")
            shutil.copyfile(sp, os.path.join(out_root, name))
    return count


def _argv_for(kind):
    """The fixed, allowlisted command line per kind. No shell, ever."""
    if kind == "pytest":
        return ["python", "-m", "pytest", "-q", "-p", "no:cacheprovider"]
    if kind == "npm":
        return ["npm", "test", "--silent"]
    raise ValueError(f"kind not allowlisted: {kind!r}")


def build_docker_command(kind, work_dir, name=None):
    """Hardened `docker run` argv for the test sandbox. Pure/testable.

    Mirrors scanner/docker_runner.build_command hardening; the work
    copy is mounted read-write at /work (tests write caches), the
    container rootfs stays read-only and there is no network.
    """
    image = PY_IMAGE if kind == "pytest" else NODE_IMAGE
    cmd = [DOCKER_BIN, "run", "--rm"]
    if name:
        cmd += ["--name", name]
    cmd += [
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
        "--pids-limit", "256",
        "--memory", "1g",
        "--cpus", "1",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=256m",
        "-e", "HOME=/tmp",
        "-e", "PYTHONDONTWRITEBYTECODE=1",
        "-e", "CI=1",
        "-v", f"{os.path.abspath(work_dir)}:/work",
        "-w", "/work",
        image,
    ]
    return cmd + _argv_for(kind)


def _tail(text):
    text = _mask(text or "")
    return text[-OUTPUT_TAIL_CHARS:]


def _run_local(kind, work_dir, timeout):
    """Host execution — explicit operator opt-in only (see docstring)."""
    if kind != "pytest":
        return {"status": "not_run",
                "reason": "npm test runs an arbitrary project script; "
                          "refused on the host even with local opt-in — "
                          "Docker sandbox required"}
    argv = [sys.executable, "-m", "pytest", "-q", "-p",
            "no:cacheprovider"]
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL")
           if k in os.environ}
    env.update({"HOME": work_dir, "PYTHONDONTWRITEBYTECODE": "1",
                "CI": "1", "PYTHONPATH": work_dir})

    def _limits():
        import resource
        resource.setrlimit(resource.RLIMIT_CPU,
                           (timeout, timeout + 5))
        resource.setrlimit(resource.RLIMIT_FSIZE,
                           (64 * 1048576, 64 * 1048576))
        resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))

    try:
        proc = subprocess.run(
            argv, cwd=work_dir, env=env, capture_output=True, text=True,
            timeout=timeout, shell=False,
            preexec_fn=_limits if os.name == "posix" else None)
    except subprocess.TimeoutExpired as e:
        return {"status": "timeout",
                "reason": f"tests exceeded {timeout}s and were killed",
                "output_tail": _tail((e.stdout or b"").decode(
                    "utf-8", "replace") if isinstance(e.stdout, bytes)
                    else (e.stdout or ""))}
    except OSError as e:
        return {"status": "error", "reason": f"could not start tests: {e}"}
    return {"status": "passed" if proc.returncode == 0 else "failed",
            "exit_code": proc.returncode,
            "output_tail": _tail((proc.stdout or "") + (proc.stderr or ""))}


def run_project_tests(project_dir, patched_rel=None, patched_src=None,
                      timeout=DEFAULT_TIMEOUT):
    """Run allowlisted project tests on a patched copy of the tree.

    ``patched_rel``/``patched_src``: apply this file content inside
    the copy before running (the AI patch). Returns a verdict dict;
    never raises on expected conditions.
    """
    started = time.time()
    detected = detect_project_tests(project_dir)
    if not detected:
        return {"status": "not_run", "kind": None,
                "reason": "no allowlisted test setup detected "
                          "(pytest test files or package.json "
                          "scripts.test); custom test commands from "
                          "project config are never executed",
                "duration_s": 0.0}
    kind = detected["kind"]
    verdict = {"kind": kind, "evidence": detected["evidence"],
               "command": " ".join(_argv_for(kind))}
    work = tempfile.mkdtemp(prefix="braimsec-test-sandbox-")
    try:
        try:
            _copy_tree(project_dir, work)
        except (ValueError, OSError) as e:
            verdict.update(status="not_run", reason=str(e))
            return verdict
        if patched_rel is not None and patched_src is not None:
            dest = os.path.realpath(os.path.join(work, patched_rel))
            if not dest.startswith(os.path.realpath(work) + os.sep):
                verdict.update(status="error",
                               reason="patched path escapes project")
                return verdict
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as f:
                f.write(patched_src)
        if shutil.which(DOCKER_BIN):
            verdict["sandbox"] = "docker"
            try:
                proc = subprocess.run(
                    build_docker_command(kind, work),
                    capture_output=True, text=True, timeout=timeout,
                    shell=False)
                verdict.update(
                    status="passed" if proc.returncode == 0 else "failed",
                    exit_code=proc.returncode,
                    output_tail=_tail((proc.stdout or "")
                                      + (proc.stderr or "")))
            except subprocess.TimeoutExpired:
                verdict.update(
                    status="timeout",
                    reason=f"tests exceeded {timeout}s in sandbox")
            except OSError as e:
                verdict.update(status="error",
                               reason=f"docker sandbox failed: {e}")
        elif os.environ.get("BRAIMSEC_ALLOW_LOCAL_TESTS") == "1":
            verdict["sandbox"] = "local-opt-in"
            verdict.update(_run_local(kind, work, timeout))
        else:
            verdict.update(
                status="not_run",
                reason="no Docker sandbox available and local test "
                          "execution is not opted in "
                          "(BRAIMSEC_ALLOW_LOCAL_TESTS=1); untrusted "
                          "project tests are never run on the host "
                          "by default")
        return verdict
    finally:
        verdict["duration_s"] = round(time.time() - started, 2)
        shutil.rmtree(work, ignore_errors=True)
