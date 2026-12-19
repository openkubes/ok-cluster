#!/usr/bin/env python3
"""Allow the Ubuntu Cilium install only on a fresh cluster or a re-run of the same pinned install.

Any other existing release (another chart version, a failed or pending revision, a different
chart or user-supplied values beyond those the Make target sets) needs a separately reviewed
upgrade, so the installer stops instead of silently downgrading, skipping minors or resetting
custom settings.
"""

import argparse
import json
import subprocess
import sys

from prepare_cilium_chart import VERSION

# Values the Ubuntu install-cni target passes. The first four are cluster specific; the rest must
# hold exactly the value the target sets.
FREE_VALUES = {"operator.replicas", "k8sServiceHost", "k8sServicePort", "kubeProxyReplacement"}
FIXED_VALUES = {
    "ingressController.enabled": False,
    "gatewayAPI.enabled": False,
    "bgpControlPlane.enabled": False,
    "tls.secretSync.enabled": False,
    "tls.readSecretsOnlyFromSecretsNamespace": True,
}


class Refusal(Exception):
    pass


def helm(kubeconfig: str, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["helm", *args, "cilium", "-n", "kube-system", "--kubeconfig", kubeconfig, "-o", "json"],
        capture_output=True, text=True, timeout=30,
    )


def flatten(values: dict, prefix: str = "") -> dict:
    flat = {}
    for key, value in values.items():
        name = f"{prefix}{key}"
        if isinstance(value, dict) and value:
            flat.update(flatten(value, f"{name}."))
        else:
            flat[name] = value
    return flat


def check(kubeconfig: str) -> None:
    status = helm(kubeconfig, "status")
    if status.returncode:
        errors = status.stderr.strip().splitlines()
        if errors and errors[-1] == "Error: release: not found":
            return
        raise Refusal("the existing release status could not be read")
    try:
        release = json.loads(status.stdout)
        state = release["info"]["status"]
        chart = release["chart"]["metadata"]
        name, version = chart["name"], chart["version"]
    except (ValueError, KeyError, TypeError):
        raise Refusal("the existing release status is malformed") from None
    if state != "deployed":
        raise Refusal(f"the existing release is {state!r}, not deployed")
    if name != "cilium" or version != VERSION:
        raise Refusal(f"the existing release is chart {name} {version}, not the pinned cilium {VERSION}")

    supplied = helm(kubeconfig, "get", "values")
    if supplied.returncode:
        raise Refusal("the existing release values could not be read")
    try:
        values = flatten(json.loads(supplied.stdout) or {})
    except (ValueError, AttributeError, TypeError):
        raise Refusal("the existing release values are malformed") from None
    for key, value in sorted(values.items()):
        if key in FREE_VALUES:
            continue
        if key not in FIXED_VALUES or value is not FIXED_VALUES[key]:
            raise Refusal(f"the existing release sets {key}, which this installer does not manage")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kubeconfig", required=True)
    args = parser.parse_args()
    try:
        check(args.kubeconfig)
    except (Refusal, OSError, subprocess.TimeoutExpired) as error:
        reason = error if isinstance(error, Refusal) else f"helm could not be run ({type(error).__name__})"
        print(
            f"Refusing Cilium install: {reason}. An existing Cilium release needs a separately "
            "reviewed upgrade; install-cni only installs a fresh cluster or re-runs the same pinned install.",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
