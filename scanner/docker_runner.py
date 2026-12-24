"""Run scan engines inside a locked-down Docker container.

Design notes
------------
Only the engines that *parse untrusted code* run in the container
(semgrep, gitleaks). SCA (OSV lookups) stays on the host: it only reads
manifests and needs the network, so isolating it would break it without
adding safety.

The container is launched with:
  --network none        no exfiltration / no SSRF from a compromised engine
  --read-only           container rootfs immutable
  -v target:/target:ro  the untrusted code is mounted read-only
  --cap-drop ALL        no new privileges possible
  --pids-limit 256      fork-bomb containment
  --memory / --cpus     resource exhaustion containment

``--config auto`` needs the network, so the image vendors a pinned
snapshot of the semgrep ruleset at *build* time (see
deploy/docker/scan-runner.Dockerfile); the entrypoint scans with the
vendored rules plus our own custom rules. A build without network
access fails loudly instead of shipping a rule-less image.

Contract: ``run_scan_isolated(target_dir, scope=None)`` returns findings
in the exact schema of ``scan_engine`` (host-absolute ``file`` paths),
so callers (api/tasks.py) can swap the engine invocation without any
other change.
"""
import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
import urllib.request
import urllib.error
import uuid

log = logging.getLogger(__name__)

DOCKER_BIN = os.environ.get("BRAIMSEC_DOCKER_BIN", "docker")
RUNNER_IMAGE = os.environ.get("BRAIMSEC_SCAN_RUNNER_IMAGE",
                              "braimsec/scan-runner:latest")
CONTAINER_TIMEOUT = int(os.environ.get("BRAIMSEC_SCAN_CONTAINER_TIMEOUT",
                                       "600"))
CONTAINER_MEMORY = os.environ.get("BRAIMSEC_SCAN_CONTAINER_MEMORY", "2g")
CONTAINER_CPUS = os.environ.get("BRAIMSEC_SCAN_CONTAINER_CPUS", "2")
CONTAINER_PIDS = os.environ.get("BRAIMSEC_SCAN_CONTAINER_PIDS", "256")

# Dedicated runner service: when BRAIMSEC_RUNNER_URL is set, sandbox scans
# go through its narrow scan-only HTTP API instead of talking to the Docker
# API directly. Production compose always sets it (the worker then holds no
# Docker access at all); the direct docker-CLI path below remains as the
# local-dev fallback.
RUNNER_URL = os.environ.get("BRAIMSEC_RUNNER_URL", "").strip().rstrip("/")
RUNNER_API_KEY = os.environ.get("RUNNER_API_KEY", "")
RUNNER_HTTP_TIMEOUT = int(os.environ.get("BRAIMSEC_RUNNER_HTTP_TIMEOUT",
                                         str(CONTAINER_TIMEOUT + 120)))


class ContainerError(RuntimeError):
    """The isolated scan could not run. Fail closed: never fall back to
    an un-isolated scan silently."""


def sandbox_mode() -> str:
    """'docker' or 'local' (default)."""
    return os.environ.get("BRAIMSEC_SCAN_SANDBOX", "local").strip().lower()


def _docker_available() -> bool:
    return shutil.which(DOCKER_BIN) is not None


def shared_dir() -> str | None:
    """The host directory shared with sibling sandbox containers.

    Sandbox containers are spawned via the Docker daemon (production: through
    the filtered socket proxy), so any host path mounted into them (-v) is resolved on the HOST, not in the
    worker container. Paths under the worker's private /tmp would mount
    as empty host dirs. Production (compose) shares HOST_DATA_DIR at the
    same path everywhere; dev (same host) returns None -> system temp.
    """
    shared = os.environ.get("HOST_DATA_DIR")
    return shared or None


def resolve_cpus() -> str | None:
    """Clamp the sandbox --cpus request to what the host actually has.

    Docker rejects `--cpus N` with rc=125 when N exceeds the host's CPU
    count, which would fail every sandboxed scan on a small VPS.
    (Found on a 1-vCPU host, 2026-10-02.)
    """
    if not CONTAINER_CPUS:
        return None
    try:
        requested = float(CONTAINER_CPUS)
    except ValueError:
        return CONTAINER_CPUS
    available = os.cpu_count() or 1
    if requested > available:
        log.warning("sandbox cpus clamped: requested=%s available=%d",
                    CONTAINER_CPUS, available)
    clamped = max(0.01, min(requested, float(available)))
    return str(int(clamped)) if clamped == int(clamped) else str(clamped)


def build_command(target_dir: str, out_dir: str,
                  image: str = RUNNER_IMAGE, name: str | None = None) -> list:
    """The hardened `docker run` invocation. Pure function, unit-tested."""
    cmd = [
        DOCKER_BIN, "run", "--rm",
    ]
    if name:
        # Named braimsec-scan-* so sandbox runs are greppable in
        # `docker ps` while running and in `docker events` afterwards.
        cmd += ["--name", name]
    cmd += [
        "--network", "none",
        "--read-only",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
    ]
    if CONTAINER_PIDS:
        cmd += ["--pids-limit", CONTAINER_PIDS]
    if CONTAINER_MEMORY:
        cmd += ["--memory", CONTAINER_MEMORY]
    cpus = resolve_cpus()
    if cpus:
        cmd += ["--cpus", cpus]
    cmd += [
        "-v", f"{os.path.abspath(target_dir)}:/target:ro",
        "-v", f"{os.path.abspath(out_dir)}:/out",
        # Writable scratch the engines need (semgrep temp files, HOME).
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m",
        "-e", "HOME=/tmp",
        image,
    ]
    return cmd


def _run_via_runner(target_dir: str, scope=None) -> list:
    """Ask the dedicated runner service to run the sandbox scan.

    Fail closed: any transport error, auth failure, or runner-side error
    raises ContainerError — never fall back to an un-isolated scan.
    """
    if not RUNNER_API_KEY:
        raise ContainerError("BRAIMSEC_RUNNER_URL is set but RUNNER_API_KEY "
                             "is missing; refusing to scan")
    target_abs = os.path.abspath(target_dir)
    payload = json.dumps({
        "target_dir": target_abs,
        "scope": [os.path.abspath(p) for p in scope] if scope else [],
    }).encode()
    req = urllib.request.Request(
        RUNNER_URL + "/v1/scans", data=payload, method="POST",
        headers={"Content-Type": "application/json",
                 "Authorization": f"Bearer {RUNNER_API_KEY}"})
    started = time.time()
    try:
        with urllib.request.urlopen(req, timeout=RUNNER_HTTP_TIMEOUT) as resp:
            body = json.load(resp)
    except urllib.error.HTTPError as e:
        try:
            detail = json.load(e).get("error", "")
        except Exception:
            detail = ""
        raise ContainerError(
            f"runner rejected the scan (HTTP {e.code}): {detail}") from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ContainerError(f"runner unreachable: {e}") from e
    findings = body.get("findings")
    if not isinstance(findings, list):
        raise ContainerError("runner returned no findings list")
    for item in findings:
        fp = item.get("file", "")
        if fp.startswith("/target/"):
            item["file"] = os.path.join(target_abs, fp[len("/target/"):])
        elif fp == "/target":
            item["file"] = target_abs
    # Ops proof, same greppable shape as the direct path below.
    log.info("runner scan ok: container=%s image=%s target=%s findings=%d "
             "(%.1fs)", body.get("container", "?"), body.get("image", "?"),
             target_abs, len(findings), time.time() - started)
    return findings


def run_scan_isolated(target_dir: str, scope=None) -> list:
    """Run semgrep+gitleaks in the sandbox container on target_dir.

    scope: optional list of absolute host paths (incremental scans);
    translated to /target-relative paths for the container.
    Returns findings with host-absolute `file` paths.
    Raises ContainerError on any failure (fail closed).
    """
    if RUNNER_URL:
        return _run_via_runner(target_dir, scope)
    if not _docker_available():
        raise ContainerError(
            f"docker binary not found ({DOCKER_BIN!r}); refusing to scan "
            "outside the sandbox")
    target_abs = os.path.abspath(target_dir)
    if not os.path.isdir(target_abs):
        raise ContainerError(f"target not a directory: {target_abs}")

    # The out dir is mounted into the sibling sandbox container, so it
    # must live on the shared volume too (see shared_dir()).
    base = shared_dir()
    if base:
        os.makedirs(os.path.join(base, "sandbox-out"), exist_ok=True)
        out_dir = tempfile.mkdtemp(prefix="braimsec-sandbox-out-",
                                   dir=os.path.join(base, "sandbox-out"))
    else:
        out_dir = tempfile.mkdtemp(prefix="braimsec-sandbox-out-")
    container_name = f"braimsec-scan-{uuid.uuid4().hex[:12]}"
    try:
        if scope:
            rel_scope = [os.path.relpath(p, target_abs) for p in scope]
            with open(os.path.join(out_dir, "scope.json"), "w") as f:
                json.dump(rel_scope, f)

        cmd = build_command(target_abs, out_dir, name=container_name)
        started = time.time()
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=CONTAINER_TIMEOUT)
        except subprocess.TimeoutExpired:
            try:
                subprocess.run([DOCKER_BIN, "kill", container_name],
                               capture_output=True, timeout=30)
            except Exception:
                pass
            raise ContainerError(
                f"sandboxed scan timed out after {CONTAINER_TIMEOUT}s")
        if proc.returncode != 0:
            raise ContainerError(
                f"sandboxed scan failed (rc={proc.returncode}): "
                f"{proc.stderr.strip()[-500:]}")

        findings_path = os.path.join(out_dir, "findings.json")
        if not os.path.isfile(findings_path):
            raise ContainerError(
                "sandboxed scan produced no findings.json "
                f"(stdout: {proc.stdout.strip()[-300:]})")
        with open(findings_path) as f:
            findings = json.load(f)

        # Translate container paths (/target/...) back to host paths.
        for item in findings:
            fp = item.get("file", "")
            if fp.startswith("/target/"):
                item["file"] = os.path.join(target_abs,
                                            fp[len("/target/"):])
            elif fp == "/target":
                item["file"] = target_abs
        # Ops proof that the engines ran inside the sandbox (containers are
        # --rm, so `docker ps -a` can't show them afterwards).
        log.info("sandbox scan ok: container=%s image=%s target=%s "
                 "findings=%d (%.1fs)",
                 container_name, RUNNER_IMAGE, target_abs,
                 len(findings), time.time() - started)
        return findings
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)
