"""Kubernetes rule-pack tests (scanner/rules/braimsec-kubernetes.yaml).

Paired vuln/hardened snippets: every rule fires on its true positive
and stays silent on the hardened counterpart (FP-discipline gate).
Also pins engine wiring (pack in _custom_pack_specs, env override).
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile

import pytest
import yaml

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

K8S_RULES = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "rules", "braimsec-kubernetes.yaml")

EXPECTED_IDS = [
    "braimsec.kubernetes.allow-privilege-escalation",
    "braimsec.kubernetes.dangerous-capabilities",
    "braimsec.kubernetes.host-namespaces",
    "braimsec.kubernetes.host-network",
    "braimsec.kubernetes.mutable-image-tag",
    "braimsec.kubernetes.no-resource-limits",
    "braimsec.kubernetes.privileged-container",
    "braimsec.kubernetes.run-as-root",
    "braimsec.kubernetes.secret-in-env",
]


def _semgrep():
    for cand in (os.environ.get("SEMGREP_BIN"), shutil.which("semgrep"),
                 os.path.expanduser("~/workspace/venvs/sgvenv/bin/semgrep")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


SG = _semgrep()
needs_sg = pytest.mark.skipif(SG is None, reason="semgrep binary not found")


def _run(files):
    d = tempfile.mkdtemp(prefix="k8s-test-")
    for name, src in files.items():
        with open(os.path.join(d, name), "w") as f:
            f.write(src)
    out = os.path.join(d, "out.json")
    subprocess.run([SG, "--json", "-o", out, "--config", K8S_RULES, d],
                   capture_output=True, timeout=300)
    with open(out) as f:
        data = json.load(f)
    res = []
    for r in data.get("results", []):
        rid = r["check_id"]
        i = rid.find("braimsec.")
        if i != -1:
            res.append((rid[i:], os.path.basename(r["path"])))
    return res


HARDENED = """apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      hostNetwork: false
      containers:
        - name: web
          image: nginx:1.27.3
          securityContext:
            privileged: false
            runAsNonRoot: true
            runAsUser: 10001
            allowPrivilegeEscalation: false
            capabilities:
              drop:
                - ALL
          resources:
            requests:
              cpu: "250m"
            limits:
              cpu: "500m"
              memory: "512Mi"
          env:
            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: db-secret
                  key: password
            - name: MODE
              value: production
"""


def _variant(old, new):
    assert old in HARDENED
    return HARDENED.replace(old, new)


VULN_CASES = {
    "privileged.yaml": (
        _variant("privileged: false", "privileged: true"),
        "braimsec.kubernetes.privileged-container"),
    "hostnet.yaml": (
        _variant("hostNetwork: false", "hostNetwork: true"),
        "braimsec.kubernetes.host-network"),
    "hostpid.yaml": (
        _variant("hostNetwork: false", "hostPID: true"),
        "braimsec.kubernetes.host-namespaces"),
    "root.yaml": (
        _variant("runAsUser: 10001", "runAsUser: 0"),
        "braimsec.kubernetes.run-as-root"),
    "root2.yaml": (
        _variant("runAsNonRoot: true", "runAsNonRoot: false"),
        "braimsec.kubernetes.run-as-root"),
    "escalation.yaml": (
        _variant("allowPrivilegeEscalation: false",
                 "allowPrivilegeEscalation: true"),
        "braimsec.kubernetes.allow-privilege-escalation"),
    "caps.yaml": (
        _variant("drop:\n                - ALL",
                 "add:\n                - SYS_ADMIN"),
        "braimsec.kubernetes.dangerous-capabilities"),
    "secret.yaml": (
        _variant("""            - name: DB_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: db-secret
                  key: password""",
                 """            - name: DB_PASSWORD
              value: plaintext-password-123"""),
        "braimsec.kubernetes.secret-in-env"),
    "latest.yaml": (
        _variant("image: nginx:1.27.3", "image: nginx:latest"),
        "braimsec.kubernetes.mutable-image-tag"),
    "untagged.yaml": (
        _variant("image: nginx:1.27.3", "image: nginx"),
        "braimsec.kubernetes.mutable-image-tag"),
    "nolimits.yaml": (
        _variant("""          resources:
            requests:
              cpu: "250m"
            limits:
              cpu: "500m"
              memory: "512Mi"
""", ""),
        "braimsec.kubernetes.no-resource-limits"),
}


def test_pack_hygiene():
    with open(K8S_RULES) as f:
        rules = yaml.safe_load(f)["rules"]
    assert sorted(r["id"] for r in rules) == EXPECTED_IDS
    for r in rules:
        assert r["languages"] == ["yaml"], r["id"]
        assert r["metadata"]["cwe"].startswith("CWE-"), r["id"]
        assert r["severity"] in ("ERROR", "WARNING"), r["id"]
    # WARNING rules must declare impact MEDIUM so the engine maps
    # them to the medium band (not high).
    for r in rules:
        if r["severity"] == "WARNING":
            assert r["metadata"]["impact"] == "MEDIUM", r["id"]


@needs_sg
def test_hardened_silent():
    assert _run({"safe.yaml": HARDENED}) == []


@needs_sg
def test_vuln_variants_fire_exactly():
    files = {name: src for name, (src, _rule) in VULN_CASES.items()}
    res = _run(files)
    for name, (_src, rule) in VULN_CASES.items():
        fired = [r for r, f in res if f == name]
        assert fired == [rule], (name, fired)


@needs_sg
def test_digest_pinned_image_silent():
    src = _variant("image: nginx:1.27.3",
                   "image: nginx@sha256:" + "a" * 64)
    assert _run({"digest.yaml": src}) == []


@needs_sg
def test_mixed_containers_only_unlimited_fires():
    src = """apiVersion: v1
kind: Pod
metadata:
  name: mixed
spec:
  containers:
    - name: a
      image: redis:7.4
      resources:
        limits:
          cpu: "250m"
    - name: b
      image: busybox:1.37
"""
    res = _run({"mixed.yaml": src})
    assert res == [("braimsec.kubernetes.no-resource-limits", "mixed.yaml")]


def test_engine_wiring():
    import scan_engine
    specs = {name: (path, langs)
             for name, path, langs in scan_engine._custom_pack_specs()}
    assert "kubernetes" in specs
    path, langs = specs["kubernetes"]
    assert path.endswith("braimsec-kubernetes.yaml")
    assert langs == {"yaml"}
    assert os.path.isfile(path)
