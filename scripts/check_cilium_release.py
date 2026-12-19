#!/usr/bin/env python3
"""Allow the Ubuntu Cilium install only on a fresh cluster or a re-run of the same pinned install.

Any other existing release (another chart version, a failed or pending revision, a different
chart, or user-supplied values other than exactly those the Make target sets) needs a separately
reviewed upgrade, so the installer stops instead of downgrading, skipping minors or resetting
custom settings.
"""

import argparse
import json
import subprocess
import sys

from prepare_cilium_chart import VERSION

NOT_FOUND = "Error: release: not found"


class Refusal(Exception):
    pass


def run(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), capture_output=True, text=True, timeout=30)


def not_found(result: subprocess.CompletedProcess) -> bool:
    errors = result.stderr.strip().splitlines()
    return result.returncode != 0 and bool(errors) and errors[-1].strip() == NOT_FOUND


def expected_values(service_host: str) -> dict:
    """The exact user-supplied values the Ubuntu install-cni target sets, with exact JSON types."""
    return {
        "operator.replicas": 1,
        "k8sServiceHost": service_host,
        "k8sServicePort": 6443,
        "kubeProxyReplacement": True,
        "ingressController.enabled": False,
        "gatewayAPI.enabled": False,
        "bgpControlPlane.enabled": False,
        "tls.secretSync.enabled": False,
        "tls.readSecretsOnlyFromSecretsNamespace": True,
    }


def flatten(values: dict, prefix: str = "") -> dict:
    flat = {}
    for key, value in values.items():
        if not isinstance(key, str) or "." in key:
            raise Refusal(f"the existing release sets a literal dotted key {key!r}")
        name = f"{prefix}{key}"
        if isinstance(value, dict):
            if not value:
                raise Refusal(f"the existing release sets an empty map at {name}")
            flat.update(flatten(value, f"{name}."))
        else:
            flat[name] = value
    return flat


def same(actual, expected) -> bool:
    # Exact type and value: 1 is not True, "6443" is not 6443.
    return type(actual) is type(expected) and actual == expected


def check(kubeconfig: str, service_host: str) -> None:
    scope = ("-n", "kube-system", "--kubeconfig", kubeconfig)
    history = run("helm", "history", "cilium", *scope, "--max", "1", "-o", "json")
    if not_found(history):
        # No Helm record. Refuse if Cilium is nonetheless present (another Helm driver, or
        # deleted release records), because an install would adopt and reset it.
        present = run("kubectl", "--kubeconfig", kubeconfig, "-n", "kube-system",
                      "get", "daemonset", "cilium", "--ignore-not-found", "-o", "name")
        if present.returncode:
            raise Refusal("the cluster could not be checked for an existing Cilium DaemonSet")
        if present.stdout.strip():
            raise Refusal("Cilium is running but has no Helm release record")
        return
    if history.returncode:
        raise Refusal("the existing release history could not be read")
    try:
        revisions = json.loads(history.stdout)
        if not isinstance(revisions, list) or len(revisions) != 1:
            raise ValueError
        status, chart = revisions[0]["status"], revisions[0]["chart"]
    except (ValueError, KeyError, TypeError):
        raise Refusal("the existing release history is malformed") from None
    if status != "deployed":
        raise Refusal(f"the latest release revision is {status!r}, not deployed")
    if chart != f"cilium-{VERSION}":
        raise Refusal(f"the existing release is chart {chart!r}, not the pinned cilium-{VERSION}")

    supplied = run("helm", "get", "values", "cilium", *scope, "-o", "json")
    if supplied.returncode:
        raise Refusal("the existing release values could not be read")
    try:
        document = json.loads(supplied.stdout)
    except ValueError:
        raise Refusal("the existing release values are malformed") from None
    if not isinstance(document, dict):
        raise Refusal("the existing release values are not the set this installer applies")
    expected = expected_values(service_host)
    flat = flatten(document)
    for key, value in sorted(flat.items()):
        if key not in expected or not same(value, expected[key]):
            raise Refusal(f"the existing release sets {key} differently from this installer")
    missing = sorted(expected.keys() - flat.keys())
    if missing:
        raise Refusal(f"the existing release does not set {', '.join(missing)} as this installer does")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    parser.add_argument("--service-host", required=True)
    args = parser.parse_args()
    try:
        if not args.service_host:
            raise Refusal("the control-plane InternalIP could not be determined")
        check(args.kubeconfig, args.service_host)
    except (Refusal, OSError, subprocess.TimeoutExpired) as error:
        reason = error if isinstance(error, Refusal) else f"a cluster query could not be run ({type(error).__name__})"
        print(
            f"Refusing Cilium install: {reason}. An existing Cilium release needs a separately "
            "reviewed upgrade; install-cni only installs a fresh cluster or re-runs the same pinned install.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
