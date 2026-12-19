#!/usr/bin/env python3
"""Offline tests for the pinned Cilium chart acquisition workflow."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import scripts.prepare_cilium_chart as acquisition  # noqa: E402


def check(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)
    print(f"PASS {message}")


def check_ubuntu_release_guard() -> None:
    with tempfile.TemporaryDirectory(prefix=".cilium-ubuntu-test-", dir=ROOT) as temporary:
        sandbox = Path(temporary)
        cluster = sandbox / "ubuntu-test"
        cluster.mkdir()
        (cluster / "cluster-config.yaml").write_text("type: ubuntu\n", encoding="utf-8")
        calls = sandbox / "helm-calls"
        kubeconfig = sandbox / "unused.yaml"
        stubs = {
            # Only chart acquisition is bypassed; the real version guard runs via Make.
            "python3": """
import os, sys
if not sys.argv[1].endswith('/prepare_cilium_chart.py'):
    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])
""",
            "kubectl": """
import os, sys
query = ' '.join(sys.argv[1:])
if 'osImage' in query:
    print('Ubuntu 24.04')
elif 'InternalIP' in query:
    print(os.environ.get('CASE_CP_IP', '192.0.2.10'))
elif 'daemonset cilium' in query:
    assert sys.argv[1:] == ['--kubeconfig', os.environ['CASE_KUBECONFIG'], '-n', 'kube-system', 'get', 'daemonset',
                            'cilium', '--ignore-not-found', '-o', 'name'], sys.argv
    if os.environ['CASE_DS'] == 'forbidden':
        sys.exit(1)
    print(os.environ['CASE_DS'])
else:
    sys.exit(9)
""",
            "helm": """
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ['HELM_CALLS']).open('a') as log:
    log.write(args[0] + '\\n')
if args[0] == 'history':
    assert args == ['history', 'cilium', '-n', 'kube-system', '--kubeconfig', os.environ['CASE_KUBECONFIG'], '--max', '1', '-o', 'json']
    history = os.environ['CASE_HISTORY']
    if history in {'absent', 'forbidden'}:
        print('Error: release: not found' if history == 'absent' else 'Error: Forbidden', file=sys.stderr)
        sys.exit(1)
    print(history)
elif args[0] == 'get':
    assert args == ['get', 'values', 'cilium', '-n', 'kube-system', '--kubeconfig', os.environ['CASE_KUBECONFIG'], '-o', 'json']
    if os.environ['CASE_VALUES'] == 'forbidden':
        print('Error: Forbidden', file=sys.stderr)
        sys.exit(1)
    print(os.environ['CASE_VALUES'])
else:
    assert args[:4] == ['upgrade', '--install', 'cilium', os.environ['CASE_CHART']]
""",
        }
        for name, source in stubs.items():
            executable = sandbox / name
            executable.write_text(f"#!{sys.executable}\n{source}", encoding="utf-8")
            executable.chmod(0o755)
        chart = sandbox / "mock-chart.tgz"
        def history(status="deployed", chart=f"cilium-{acquisition.VERSION}"):
            # The shape `helm history -o json` prints (Helm 3.10-3.17).
            return json.dumps([{"revision": 1, "updated": "2026-12-19T00:00:00Z", "status": status,
                                "chart": chart, "app_version": acquisition.VERSION, "description": "Install complete"}])

        def values(**overrides):
            document = {
                "operator": {"replicas": 1}, "k8sServiceHost": "192.0.2.10", "k8sServicePort": 6443,
                "kubeProxyReplacement": True, "ingressController": {"enabled": False},
                "gatewayAPI": {"enabled": False}, "bgpControlPlane": {"enabled": False},
                "tls": {"secretSync": {"enabled": False}, "readSecretsOnlyFromSecretsNamespace": True},
            }
            document.update(overrides)
            return json.dumps(document)

        refused = "differently from this installer"
        cases = (
            # label, history output, values output, cilium DaemonSet, Helm calls, diagnostic
            ("absent", "absent", "unused", "", ["history", "upgrade"], ""),
            ("absent record, Cilium running", "absent", "unused", "daemonset.apps/cilium", ["history"], "no Helm release record"),
            ("absent record, DaemonSet unreadable", "absent", "unused", "forbidden", ["history"], "could not be checked"),
            ("same pin, same values", history(), values(), "", ["history", "get", "upgrade"], ""),
            ("same pin, no values", history(), "null", "", ["history", "get"], "not the set"),
            ("same pin, subset of values", history(), json.dumps({"operator": {"replicas": 1}}), "", ["history", "get"], "does not set"),
            ("newer", history(chart="cilium-1.20.6"), values(), "", ["history"], "not the pinned"),
            ("older", history(chart="cilium-1.19.5"), values(), "", ["history"], "not the pinned"),
            ("prerelease of the pin", history(chart=f"cilium-{acquisition.VERSION}-rc.1"), values(), "", ["history"], "not the pinned"),
            ("other chart", history(chart=f"cilium-enterprise-{acquisition.VERSION}"), values(), "", ["history"], "not the pinned"),
            ("failed", history(status="failed"), values(), "", ["history"], "not deployed"),
            ("pending upgrade", history(status="pending-upgrade"), values(), "", ["history"], "not deployed"),
            ("missing status", json.dumps([{"revision": 1, "chart": f"cilium-{acquisition.VERSION}"}]), values(), "", ["history"], "malformed"),
            ("two revisions", json.dumps(json.loads(history()) * 2), values(), "", ["history"], "malformed"),
            ("unreadable history", "forbidden", values(), "", ["history"], "could not be read"),
            ("malformed history", "not json", values(), "", ["history"], "malformed"),
            ("custom ingress", history(), values(ingressController={"enabled": True}), "", ["history", "get"], refused),
            ("integer for a boolean", history(), values(tls={"secretSync": {"enabled": False}, "readSecretsOnlyFromSecretsNamespace": 1}), "", ["history", "get"], refused),
            ("zero for false", history(), values(ingressController={"enabled": 0}), "", ["history", "get"], refused),
            ("custom API host", history(), values(k8sServiceHost="10.0.0.100"), "", ["history", "get"], refused),
            ("custom API port", history(), values(k8sServicePort=7445), "", ["history", "get"], refused),
            ("port as a string", history(), values(k8sServicePort="6443"), "", ["history", "get"], refused),
            ("kube-proxy replacement off", history(), values(kubeProxyReplacement=False), "", ["history", "get"], refused),
            ("three operator replicas", history(), values(operator={"replicas": 3}), "", ["history", "get"], refused),
            ("extra value", history(), values(hubble={"relay": {"enabled": True}}), "", ["history", "get"], refused),
            ("empty map", history(), values(hubble={}), "", ["history", "get"], "empty map"),
            ("literal dotted key", history(), json.dumps({"ingressController": {"enabled": True}, "ingressController.enabled": False}), "", ["history", "get"], "dotted key"),
            ("unreadable values", history(), "forbidden", "", ["history", "get"], "could not be read"),
            ("malformed values", history(), "[1]", "", ["history", "get"], "not the set"),
            ("falsy non-map values", history(), "false", "", ["history", "get"], "not the set"),
            ("no control-plane IP", "absent", "unused", "", [], "control-plane InternalIP could not be determined"),
        )
        for label, history_output, values_output, daemonset, expected, diagnostic in cases:
            calls.write_text("", encoding="utf-8")
            result = subprocess.run(
                ["make", "--no-print-directory", "-o", "kubeconfig", "install-cni",
                 f"CLUSTER={cluster.name}", f"CLUSTERS_DIR={sandbox}", f"GUEST_KUBECONFIG={kubeconfig}",
                 f"CILIUM_CHART={chart}", "OK_CLI_VERSION=offline", "OK_CLI_REVISION=offline",
                 "OK147_IMAGE_REVISION=offline", "OK147_IMAGE_CREATED=offline"],
                cwd=ROOT, capture_output=True, text=True, timeout=10,
                env=dict(os.environ, PATH=f"{sandbox}{os.pathsep}{os.environ['PATH']}",
                         HELM_CALLS=str(calls), CASE_HISTORY=history_output, CASE_VALUES=values_output, CASE_DS=daemonset,
                         CASE_CP_IP="" if label == "no control-plane IP" else "192.0.2.10", CASE_KUBECONFIG=str(kubeconfig),
                         CASE_CHART=str(chart)),
            )
            helm_calls = calls.read_text(encoding="utf-8").splitlines()
            allowed = bool(expected) and expected[-1] == "upgrade"
            check(
                helm_calls == expected and (result.returncode == 0) == allowed and diagnostic in result.stderr,
                f"Ubuntu release guard ({label}): Helm calls {helm_calls}, exit {result.returncode}",
            )


def main() -> int:
    check(
        acquisition.VERSION == "1.19.6"
        and acquisition.AUTHORITATIVE_URL
        == "https://helm.cilium.io/cilium-1.19.6.tgz"
        and acquisition.EXPECTED_SHA256
        == "21c43cf53841f9ab0375047d95aa4c64051ea52bbd2c679416e6408f5f1c9179",
        "version, authoritative source, and digest are exact pins",
    )
    original_digest = acquisition.EXPECTED_SHA256
    try:
        payload = b"offline pinned chart fixture\n"
        acquisition.EXPECTED_SHA256 = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory(
            prefix=".cilium-tool-test-", dir=ROOT
        ) as temporary:
            directory = Path(temporary)
            source = directory / "predownloaded.tgz"
            cache = directory / ".tools" / acquisition.FILENAME
            source.write_bytes(payload)
            ready = acquisition.prepare(cache, source=source)
            first_mtime = cache.stat().st_mtime_ns
            source.write_bytes(b"a different source must not replace cache")
            reused = acquisition.prepare(cache, source=source)
            check(
                ready.startswith("READY ")
                and reused.startswith("REUSED ")
                and cache.read_bytes() == payload
                and cache.stat().st_mtime_ns == first_mtime,
                "valid cache is atomically published and idempotently reused",
            )
            cache.write_bytes(b"corrupt")
            try:
                acquisition.prepare(cache, source=source)
            except acquisition.ChartAcquisitionError:
                mismatch_failed = True
            else:
                mismatch_failed = False
            check(
                mismatch_failed and cache.read_bytes() == b"corrupt",
                "invalid cache fails closed without silent replacement",
            )
            absent = directory / "absent" / acquisition.FILENAME
            try:
                acquisition.prepare(absent, verify_only=True)
            except acquisition.ChartAcquisitionError:
                verify_only_failed = True
            else:
                verify_only_failed = False
            check(
                verify_only_failed,
                "verify-only mode never performs an implicit download",
            )
            downloaded = directory / "download" / acquisition.FILENAME
            original_download = acquisition.download
            download_calls = []

            def fake_download(destination: Path) -> None:
                download_calls.append(destination)
                destination.write_bytes(payload)

            acquisition.download = fake_download
            try:
                acquisition.prepare(downloaded)
            finally:
                acquisition.download = original_download
            check(
                download_calls
                and downloaded.read_bytes() == payload,
                "online mode stages the authoritative download before publish",
            )
            check(
                not list(cache.parent.glob("*.tmp")),
                "atomic staging leaves no temporary artifact",
            )
    finally:
        acquisition.EXPECTED_SHA256 = original_digest

    makefile = (ROOT / "Makefile").read_text(encoding="utf-8")
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    install_cni = makefile.split("\ninstall-cni:", 1)[1].split("\ninstall-storage:", 1)[0]
    talos_install, ubuntu_install = install_cni.split(
        'if [ "$$CLUSTER_TYPE" = "talos" ] || '
        '[ "$$CLUSTER_TYPE" = "talos-mgmt" ]; then',
        1,
    )[1].split("\n\telse \\", 1)
    check(
        "prepare-cilium-chart:" in makefile
        and "--verify-only" in makefile
        and 'FLATCAR_CILIUM_CHART="$(pwd)/.tools/cilium-1.19.6.tgz"'
        in readme,
        "supported Make and explicit Flatcar usage are documented",
    )
    check(
        'helm upgrade --install cilium "$(CILIUM_CHART)"' in talos_install
        and "cilium/cilium" not in talos_install,
        "Talos provisioning uses only the pre-verified local chart",
    )
    for setting in (
        "tls.secretSync.enabled=false",
        "tls.readSecretsOnlyFromSecretsNamespace=true",
    ):
        check(f"--set {setting}" in talos_install, f"Talos install sets {setting}")

    local_install = 'helm upgrade --install cilium "$(CILIUM_CHART)"'
    check(
        local_install in ubuntu_install
        and "cilium/cilium" not in ubuntu_install
        and "helm repo" not in ubuntu_install,
        "Ubuntu installs only the pinned local chart without a Helm repo lookup",
    )
    verify, _, _ = ubuntu_install.partition(local_install)
    check(
        "scripts/prepare_cilium_chart.py" in verify
        and '--verify-only --cache "$(CILIUM_CHART)"' in verify,
        "Ubuntu verifies the local chart before Helm install",
    )
    for setting in (
        "ingressController.enabled=false",
        "gatewayAPI.enabled=false",
        "bgpControlPlane.enabled=false",
        "tls.secretSync.enabled=false",
        "tls.readSecretsOnlyFromSecretsNamespace=true",
    ):
        check(f"--set {setting}" in ubuntu_install, f"Ubuntu install sets {setting}")
    check_ubuntu_release_guard()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
