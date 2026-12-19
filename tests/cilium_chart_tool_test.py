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
import sys
query = ' '.join(sys.argv[1:])
if 'osImage' in query:
    print('Ubuntu 24.04')
elif 'InternalIP' in query:
    print('192.0.2.10')
else:
    sys.exit(9)
""",
            "helm": """
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
with Path(os.environ['HELM_CALLS']).open('a') as log:
    log.write(args[0] + '\\n')
if args[0] == 'status':
    assert args == ['status', 'cilium', '-n', 'kube-system', '--kubeconfig', os.environ['CASE_KUBECONFIG'], '-o', 'json']
    status = os.environ['CASE_STATUS']
    if status in {'absent', 'forbidden'}:
        print('Error: release: not found' if status == 'absent' else 'Error: Forbidden', file=sys.stderr)
        sys.exit(1)
    print(status)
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
        def release(status="deployed", name="cilium", version=acquisition.VERSION):
            return json.dumps({"info": {"status": status}, "chart": {"metadata": {"name": name, "version": version}}})

        ours = json.dumps({
            "operator": {"replicas": 1}, "k8sServiceHost": "192.0.2.10", "k8sServicePort": 6443,
            "kubeProxyReplacement": True, "ingressController": {"enabled": False}, "gatewayAPI": {"enabled": False},
            "bgpControlPlane": {"enabled": False},
            "tls": {"secretSync": {"enabled": False}, "readSecretsOnlyFromSecretsNamespace": True},
        })
        cases = (
            # label, status output, values output, Helm calls, diagnostic
            ("absent", "absent", "unused", ["status", "upgrade"], ""),
            ("same pin, same values", release(), ours, ["status", "get", "upgrade"], ""),
            ("same pin, no values", release(), "null", ["status", "get", "upgrade"], ""),
            ("newer", release(version="1.20.6"), ours, ["status"], "not the pinned cilium"),
            ("older", release(version="1.19.5"), ours, ["status"], "not the pinned cilium"),
            ("prerelease of the pin", release(version=acquisition.VERSION + "-rc.1"), ours, ["status"], "not the pinned cilium"),
            ("other chart", release(name="cilium-enterprise"), ours, ["status"], "not the pinned cilium"),
            ("failed", release(status="failed"), ours, ["status"], "not deployed"),
            ("pending upgrade", release(status="pending-upgrade"), ours, ["status"], "not deployed"),
            ("missing status", json.dumps({"chart": {"metadata": {"name": "cilium", "version": acquisition.VERSION}}}), ours, ["status"], "malformed"),
            ("unreadable status", "forbidden", ours, ["status"], "could not be read"),
            ("malformed status", "not json", ours, ["status"], "malformed"),
            ("custom ingress", release(), json.dumps({"ingressController": {"enabled": True}}), ["status", "get"], "ingressController.enabled"),
            ("extra value", release(), json.dumps({"hubble": {"relay": {"enabled": True}}}), ["status", "get"], "hubble.relay.enabled"),
            ("unreadable values", release(), "forbidden", ["status", "get"], "could not be read"),
            ("malformed values", release(), "[1]", ["status", "get"], "malformed"),
        )
        for label, status, values, expected, diagnostic in cases:
            calls.write_text("", encoding="utf-8")
            result = subprocess.run(
                ["make", "--no-print-directory", "-o", "kubeconfig", "install-cni",
                 f"CLUSTER={cluster.name}", f"CLUSTERS_DIR={sandbox}", f"GUEST_KUBECONFIG={kubeconfig}",
                 f"CILIUM_CHART={chart}", "OK_CLI_VERSION=offline", "OK_CLI_REVISION=offline",
                 "OK147_IMAGE_REVISION=offline", "OK147_IMAGE_CREATED=offline"],
                cwd=ROOT, capture_output=True, text=True, timeout=10,
                env=dict(os.environ, PATH=f"{sandbox}{os.pathsep}{os.environ['PATH']}",
                         HELM_CALLS=str(calls), CASE_STATUS=status, CASE_VALUES=values, CASE_KUBECONFIG=str(kubeconfig),
                         CASE_CHART=str(chart)),
            )
            helm_calls = calls.read_text(encoding="utf-8").splitlines()
            allowed = expected[-1] == "upgrade"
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
